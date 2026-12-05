package worker

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// MySQL / MariaDB client-server protocol (DIS-11).
//
// The wire protocol frames every message as a 4-byte header — a 3-byte
// little-endian payload length plus a 1-byte sequence id — followed by the
// payload. A fresh command from the client resets the sequence to 0, and the
// server's reply to it runs seq 1, 2, ...; the handshake greeting is the only
// server packet at seq 0. This dissector covers the plaintext command phase:
//
//   - Client (request): COM_QUERY / COM_STMT_PREPARE surface the SQL text;
//     COM_STMT_EXECUTE surfaces the statement id. Handshake-response and auth
//     packets (seq != 0) are skipped, and a CLIENT_SSL upgrade is detected and
//     the direction stopped cleanly rather than framing TLS ciphertext as
//     MySQL packets.
//   - Server (response): the initial handshake greeting + auth exchange are
//     skipped; OK / ERR / result-set replies are then paired FIFO with the
//     pending requests, exactly like the Postgres dissector.
//
// TLS-wrapped MySQL and LOCAL INFILE transfers are not decoded here.

const (
	// mysqlMaxPayload bounds how much of one packet payload is materialized in
	// memory (the pgMaxPayload analog). A wire packet's length is inherently
	// capped at 0xFFFFFF (16 MiB-1) by the 3-byte length field, but we only
	// ever need the leading command byte + a bounded prefix of SQL text, so
	// anything past this cap is discarded rather than allocated.
	mysqlMaxPayload = 4 << 20
	// mysqlHandshakePeek is how many bytes of a handshake-phase (seq != 0)
	// client packet we materialize to test for the CLIENT_SSL capability.
	mysqlHandshakePeek   = 36
	mysqlMaxColumns      = 4096
	mysqlMaxShownColumns = 64
	mysqlMaxShownResults = 32
	mysqlMaxPacket       = 0xffffff
	mysqlMoreResults     = 0x0008 // SERVER_MORE_RESULTS_EXISTS
	mysqlColumnPreview   = 4096
	mysqlErrorPreview    = 1024
	mysqlOKPreview       = 32
	mysqlResultComplete  = "complete"
	mysqlResultPartial   = "partial"
	mysqlResultError     = "error"
)

var errMySQLPacket = errors.New("invalid or out-of-sequence MySQL packet")

// MySQL client command bytes (first payload byte of a command-phase packet).
const (
	comQuit        = 0x01
	comInitDB      = 0x02
	comQuery       = 0x03
	comPing        = 0x0e
	comStmtPrepare = 0x16
	comStmtExecute = 0x17
	comStmtClose   = 0x19
)

// MySQL response first-payload-byte markers.
const (
	mysqlOK  = 0x00
	mysqlEOF = 0xfe
	mysqlERR = 0xff
)

// clientSSLCapability is CLIENT_SSL in the 4-byte little-endian capability
// flags a client sends in its (short) SSL-request packet before a TLS upgrade.
const clientSSLCapability = 0x00000800

// consumeMySQLID dissects one direction of a MySQL connection. isRequest means
// client -> server (commands); the other direction carries server replies.
func (p *pipeline) consumeMySQLID(c connID, r io.Reader, isRequest bool) {
	r, cr := p.capture(r, p.rawScrubberFor(api.ProtocolMySQL, isRequest))
	br := bufio.NewReader(r)
	key := c.key()
	if isRequest {
		src, dst := c.endpoints()
		p.mysqlRequests(br, cr, key, src, dst)
		return
	}
	p.mysqlResponses(br, cr, c.responseFlow(api.ProtocolMySQL))
}

// readMySQLHeader reads the 4-byte packet header, returning the payload length
// and sequence id. The length is inherently bounded to 0xFFFFFF by the 3-byte
// field.
func readMySQLHeader(br *bufio.Reader) (length int, seq byte, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(br, hdr[:]); err != nil {
		return 0, 0, err
	}
	length = int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	return length, hdr[3], nil
}

// readMySQLPayload materializes a bounded prefix (min(length, cap)) of a
// packet payload and discards the rest so the stream stays framed.
func readMySQLPayload(br *bufio.Reader, length, cap int) ([]byte, error) {
	take := length
	if take > cap {
		take = cap
	}
	if take < 0 {
		take = 0
	}
	buf := make([]byte, take)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, err
	}
	if length > take {
		if _, err := io.CopyN(io.Discard, br, int64(length-take)); err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// discardN drops the next n bytes from br (a skipped packet's payload).
func discardN(br *bufio.Reader, n int) error {
	if n <= 0 {
		return nil
	}
	_, err := io.CopyN(io.Discard, br, int64(n))
	return err
}

func (p *pipeline) mysqlRequests(br *bufio.Reader, cr *capReader, key connTuple, src, dst api.Endpoint) {
	for {
		length, seq, err := readMySQLHeader(br)
		if err != nil {
			return
		}
		// Only command-phase packets carry a command: a fresh command resets the
		// sequence to 0, whereas the handshake response and every auth packet
		// carry seq >= 1. This also skips the continuation packets of a >16 MiB
		// command (seq > 0) — the command byte was already captured from seq 0.
		if seq != 0 {
			peek, err := readMySQLPayload(br, length, mysqlHandshakePeek)
			if err != nil {
				return
			}
			// A CLIENT_SSL short request means the rest of the connection is
			// TLS-encrypted; stop cleanly instead of misframing ciphertext.
			if isMySQLSSLRequest(peek, length) {
				_, _ = io.Copy(io.Discard, br)
				return
			}
			continue
		}
		payload, err := readMySQLPayload(br, length, mysqlMaxPayload)
		if err != nil {
			return
		}
		if len(payload) == 0 {
			continue
		}
		switch cmd := payload[0]; cmd {
		case comQuery, comStmtPrepare:
			name := "COM_QUERY"
			if cmd == comStmtPrepare {
				name = "COM_STMT_PREPARE"
			}
			p.enqueueRequest(key, api.ProtocolMySQL, mysqlQueryPayload(payload[1:], name, rawOf(cr)), src, dst)
		case comStmtExecute:
			summary := "COM_STMT_EXECUTE"
			if len(payload) >= 5 {
				id := binary.LittleEndian.Uint32(payload[1:5])
				summary = "EXECUTE stmt " + strconv.FormatUint(uint64(id), 10)
			}
			pl := api.Payload{Summary: summary, Raw: rawOf(cr), MySQL: &api.MySQLDetail{Command: "COM_STMT_EXECUTE"}}
			p.enqueueRequest(key, api.ProtocolMySQL, pl, src, dst)
		case comInitDB, comPing:
			// These elicit a plain OK/ERR reply; enqueue a generic entry so the
			// FIFO pairing on the response side stays aligned.
			pl := api.Payload{Summary: mysqlCommandName(cmd), Raw: rawOf(cr), MySQL: &api.MySQLDetail{Command: mysqlCommandName(cmd)}}
			p.enqueueRequest(key, api.ProtocolMySQL, pl, src, dst)
		default:
			// COM_QUIT / COM_STMT_CLOSE (no server reply) and every other command
			// are not enqueued: enqueuing a request whose response we never pop
			// (or whose reply shape we don't model) would desync the FIFO. This is
			// the same documented head-of-line limitation the Postgres dissector
			// carries.
		}
	}
}

func (p *pipeline) mysqlResponses(br *bufio.Reader, cr *capReader, flow responseFlow) {
	firstPacket, inHandshake, prepareEOF := true, false, false
	for {
		length, seq, err := readMySQLHeader(br)
		if err != nil {
			return
		}
		payload, err := readMySQLPayload(br, length, mysqlErrorPreview)
		if err != nil {
			if !inHandshake && seq != 0 {
				if pr, _ := p.mysqlPending(flow.key); pr != nil {
					p.mysqlFinish(flow, pr, &mysqlReply{}, rawOf(cr), err)
				}
			}
			return
		}
		if firstPacket {
			firstPacket = false
			// A server greeting (protocol version 10 = 0x0a, or the legacy 9) at
			// seq 0 means capture began at connection start: skip the greeting
			// plus the auth exchange up to (and including) the OK/ERR that
			// concludes it. Absent a greeting we started mid-stream, already in
			// the command phase, so we fall straight through to pairing.
			if seq == 0 && len(payload) > 0 && (payload[0] == 0x0a || payload[0] == 0x09) {
				inHandshake = true
				continue
			}
		}
		if inHandshake {
			if len(payload) > 0 && (payload[0] == mysqlOK || payload[0] == mysqlERR) {
				inHandshake = false
			}
			continue
		}
		if len(payload) == 0 {
			return
		}
		if prepareEOF {
			prepareEOF = false
			if len(payload) == 5 && payload[0] == mysqlEOF {
				continue
			}
		}
		pr, cmd := p.mysqlPending(flow.key)
		packets := mysqlPackets{br: br, seq: seq}
		var reply mysqlReply
		if cmd == "COM_STMT_PREPARE" && payload[0] == mysqlOK {
			reply.summary, prepareEOF, err = packets.prepare(payload)
		} else {
			err = packets.results(payload, cmd == "COM_STMT_EXECUTE", &reply)
		}
		p.mysqlFinish(flow, pr, &reply, rawOf(cr), err)
		if err != nil {
			// Without a valid response boundary we can't interpret the next
			// packet as a new command reply.
			return
		}
	}
}

func (p *pipeline) mysqlPending(key connTuple) (*pendingReq, string) {
	for attempt := 0; ; attempt++ {
		p.mu.Lock()
		if cs := p.conns[key]; cs != nil && len(cs.reqs) > 0 {
			pr := cs.reqs[0]
			req := pr.req.MySQL
			p.mu.Unlock()
			if req != nil {
				return pr, req.Command
			}
			return pr, ""
		}
		stream := p.pairingStreams[key]
		wait := (stream == nil || stream.afPacket == 0) && p.unsyncedLocked(key) == ""
		p.mu.Unlock()
		if !wait || attempt >= completeResponsePairRetries {
			return nil, ""
		}
		time.Sleep(completeResponsePairDelay)
	}
}

// Only consume the slot that was visible when this command's reply began.
// In particular, a request arriving while an orphan reply was drained is
// not evidence that the reply belongs to it.
func (p *pipeline) mysqlFinish(flow responseFlow, pr *pendingReq, reply *mysqlReply, raw *api.RawView, err error) {
	pl, status := reply.payload(raw, err)
	key := flow.key
	p.mu.Lock()
	reason := p.unsyncedLocked(key)
	if cs := p.conns[key]; reason == "" && pr != nil && cs != nil && len(cs.reqs) > 0 && cs.reqs[0] == pr {
		cs.reqs[0] = nil
		cs.reqs = cs.reqs[1:]
		p.releasePendingLocked(&pr.charge)
		p.mu.Unlock()
		p.emitPair(key, pr, pendingResp{payload: pl, status: status})
		return
	}
	p.mu.Unlock()
	if reason == "" {
		reason = pairingNoRequest
	}
	p.emitUnpairedResponse(flow, pendingResp{payload: pl, status: status}, reason)
}

type mysqlPackets struct {
	br  *bufio.Reader
	seq byte // last packet of this command; sequence wraps at 255
}

func (r *mysqlPackets) next() (int, error) {
	length, seq, err := readMySQLHeader(r.br)
	if err != nil {
		return 0, err
	}
	if seq != r.seq+1 {
		return 0, errMySQLPacket
	}
	r.seq = seq
	return length, nil
}

func (r *mysqlPackets) packet(preview int) ([]byte, error) {
	length, err := r.next()
	if err != nil {
		return nil, err
	}
	if length == 0 || length == mysqlMaxPacket {
		return nil, errMySQLPacket
	}
	return readMySQLPayload(r.br, length, preview)
}

// PREPARE_OK has two definition blocks, each followed by an EOF only in the
// legacy dialect. Defer checking for the final EOF until the next packet
// arrives so a modern server need not send another reply to emit this one.
func (r *mysqlPackets) prepare(b []byte) (summary string, trailingEOF bool, err error) {
	if len(b) < 12 || len(b) > 13 || b[9] != 0 {
		return "", false, errMySQLPacket
	}
	ncols := int(binary.LittleEndian.Uint16(b[5:7]))
	nparams := int(binary.LittleEndian.Uint16(b[7:9]))
	if ncols > mysqlMaxColumns || nparams > mysqlMaxColumns {
		return "", false, errMySQLPacket
	}
	summary = "PREPARED (" + strconv.Itoa(nparams) + " params, " + strconv.Itoa(ncols) + " columns)"
	if len(b) == 13 && b[12] == 0 { // CLIENT_OPTIONAL_RESULTSET_METADATA
		return summary, false, nil
	}
	for _, count := range []int{nparams, ncols} {
		if count == 0 {
			continue
		}
		if trailingEOF {
			hdr, err := r.br.Peek(5)
			if err != nil {
				return "", false, err
			}
			if hdr[0] == 5 && hdr[1] == 0 && hdr[2] == 0 && hdr[4] == mysqlEOF {
				if _, err := r.packet(0); err != nil {
					return "", false, err
				}
			}
		}
		for range count {
			if _, err := r.packet(0); err != nil {
				return "", false, err
			}
		}
		trailingEOF = true
	}
	return summary, trailingEOF, nil
}

type mysqlReply struct {
	detail  api.MySQLDetail
	summary string
	hasRows bool
}

func (o *mysqlReply) add(result api.MySQLResult) {
	o.detail.ResultCount++
	o.detail.RowsReturned += result.RowsReturned
	if math.MaxUint64-o.detail.RowsAffected < result.RowsAffected {
		o.detail.RowsAffected = math.MaxUint64
	} else {
		o.detail.RowsAffected += result.RowsAffected
	}
	o.hasRows = o.hasRows || result.Kind == "rows"
	if len(o.detail.Results) < mysqlMaxShownResults {
		o.detail.Results = append(o.detail.Results, result)
	}
}

func (o *mysqlReply) serverError(b []byte) error {
	if len(b) < 3 {
		return errMySQLPacket
	}
	o.detail.ErrorCode, o.detail.SQLState, o.detail.ErrorMessage = parseMySQLErr(b)
	o.detail.ResultState = mysqlResultError
	o.summary = mysqlErrSummary(o.detail.ErrorCode, o.detail.ErrorMessage)
	return nil
}

func (o *mysqlReply) payload(raw *api.RawView, err error) (api.Payload, string) {
	d := &o.detail
	status := "success"
	switch {
	case err != nil:
		d.ResultState, status = mysqlResultPartial, "warning"
		o.summary = "Partial capture: " + err.Error()
	case d.ResultState == mysqlResultError:
		status = "error"
	default:
		d.ResultState = mysqlResultComplete
		if o.summary == "" {
			switch {
			case d.ResultCount > 1:
				o.summary = strconv.Itoa(d.ResultCount) + " results (" +
					strconv.Itoa(d.RowsReturned) + " rows returned, " + strconv.FormatUint(d.RowsAffected, 10) + " affected)"
			case o.hasRows:
				o.summary = strconv.Itoa(d.RowsReturned) + " rows"
			case d.RowsAffected > 0:
				o.summary = "OK (" + strconv.FormatUint(d.RowsAffected, 10) + " rows affected)"
			default:
				o.summary = "OK"
			}
		}
	}
	rows := d.RowsReturned
	if !o.hasRows {
		// Preserve RowCount for older clients on affected-only responses.
		rows = int(min(d.RowsAffected, math.MaxInt))
	}
	return api.Payload{Summary: o.summary, RowCount: rows, Raw: raw, MySQL: d}, status
}

func (r *mysqlPackets) results(first []byte, binaryRows bool, out *mysqlReply) error {
	for {
		var flags uint16
		switch first[0] {
		case mysqlERR:
			out.add(api.MySQLResult{Kind: "error"})
			return out.serverError(first)
		case mysqlOK:
			affected, status, ok := mysqlOKFields(first[1:])
			if !ok {
				return errMySQLPacket
			}
			flags = status
			out.add(api.MySQLResult{Kind: "ok", RowsAffected: affected})
		default:
			ncols, n := mysqlLenEncInt(first)
			if n == 0 || ncols == 0 || ncols > mysqlMaxColumns {
				return errMySQLPacket
			}
			result := api.MySQLResult{Kind: "rows", ColumnCount: int(ncols)}
			gatherColumns := len(out.detail.Results) < mysqlMaxShownResults
			// An optional extra metadata_follows byte of zero means the
			// client already has the definitions for this result.
			metadata := len(first) != n+1 || first[n] != 0
			status, err := r.resultSet(&result, binaryRows, metadata, gatherColumns, out)
			out.add(result)
			if err != nil || out.detail.ResultState == mysqlResultError {
				return err
			}
			flags = status
		}
		if flags&mysqlMoreResults == 0 {
			return nil
		}
		var err error
		first, err = r.packet(mysqlErrorPreview)
		if err != nil {
			return err
		}
	}
}

func (r *mysqlPackets) resultSet(result *api.MySQLResult, binaryRows, metadata, gatherColumns bool, out *mysqlReply) (uint16, error) {
	if metadata {
		for i := range result.ColumnCount {
			preview := 1
			if gatherColumns && i < mysqlMaxShownColumns {
				preview = mysqlColumnPreview
			}
			length, err := r.next()
			if err != nil {
				return 0, err
			}
			if length == 0 || length == mysqlMaxPacket {
				return 0, errMySQLPacket
			}
			marker, err := r.br.Peek(1)
			if err != nil {
				return 0, err
			}
			if marker[0] == mysqlERR {
				b, err := readMySQLPayload(r.br, length, mysqlErrorPreview)
				if err != nil {
					return 0, err
				}
				return 0, out.serverError(b)
			}
			b, err := readMySQLPayload(r.br, length, preview)
			if err != nil {
				return 0, err
			}
			if col, ok := mysqlParseColumn(b); ok {
				result.Columns = append(result.Columns, col)
			}
		}
	}
	seenLegacyEOF := false
	for {
		length, err := r.next()
		if err != nil {
			return 0, err
		}
		if length == 0 {
			return 0, errMySQLPacket
		}
		marker, err := r.br.ReadByte()
		if err != nil {
			return 0, err
		}
		switch {
		case marker == mysqlERR:
			b, err := readMySQLPayload(r.br, length-1, mysqlErrorPreview)
			if err != nil {
				return 0, err
			}
			return 0, out.serverError(append([]byte{marker}, b...))
		case marker == mysqlEOF && length < mysqlMaxPacket:
			// A length-encoded text field starting with 0xfe is >=16 MiB,
			// so it must start in a maximum-length physical packet.
			b, err := readMySQLPayload(r.br, length-1, mysqlOKPreview)
			if err != nil {
				return 0, err
			}
			if length == 5 {
				if !seenLegacyEOF && metadata && result.RowsReturned == 0 {
					seenLegacyEOF = true // column-section EOF, not the result terminator
					continue
				}
				return binary.LittleEndian.Uint16(b[2:4]), nil
			}
			_, flags, ok := mysqlOKFields(b)
			if !ok {
				return 0, errMySQLPacket
			}
			return flags, nil
		case binaryRows && (marker != mysqlOK || length < 1+(result.ColumnCount+9)/8),
			!binaryRows && length < result.ColumnCount:
			return 0, errMySQLPacket
		}
		if err := discardN(r.br, length-1); err != nil {
			return 0, err
		}
		// A maximum-length physical packet continues the same logical row,
		// including the empty final packet for an exact multiple.
		for length == mysqlMaxPacket {
			length, err = r.next()
			if err != nil {
				return 0, err
			}
			if err := discardN(r.br, length); err != nil {
				return 0, err
			}
		}
		result.RowsReturned++
	}
}

func mysqlParseColumn(b []byte) (api.MySQLColumn, bool) {
	var name string
	// catalog, schema, table, original table, column name, original name
	for i := range 6 {
		length, n := mysqlLenEncInt(b)
		if n == 0 || length > uint64(len(b)-n) {
			return api.MySQLColumn{}, false
		}
		b = b[n:]
		if i == 4 {
			name = string(b[:min(int(length), 256)])
		}
		b = b[length:]
	}
	if len(b) < 13 || b[0] != 0x0c {
		return api.MySQLColumn{}, false
	}
	return api.MySQLColumn{Name: name, Type: mysqlColumnType(b[7])}, true
}

func mysqlColumnType(code byte) string {
	types := [...]string{
		0: "DECIMAL", 1: "TINY", 2: "SHORT", 3: "LONG", 4: "FLOAT", 5: "DOUBLE", 6: "NULL", 7: "TIMESTAMP",
		8: "LONGLONG", 9: "INT24", 10: "DATE", 11: "TIME", 12: "DATETIME", 13: "YEAR",
		14: "NEWDATE", 15: "VARCHAR", 16: "BIT", 17: "TIMESTAMP2", 18: "DATETIME2", 19: "TIME2",
		245: "JSON", 246: "NEWDECIMAL", 247: "ENUM", 248: "SET", 249: "TINY_BLOB", 250: "MEDIUM_BLOB",
		251: "LONG_BLOB", 252: "BLOB", 253: "VAR_STRING", 254: "STRING", 255: "GEOMETRY",
	}
	if name := types[code]; name != "" {
		return name
	}
	return "0x" + strconv.FormatUint(uint64(code), 16)
}

// mysqlLenEncInt decodes a MySQL length-encoded integer from the front of b,
// returning the bytes consumed (zero when malformed).
func mysqlLenEncInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch c := b[0]; {
	case c < 0xfb:
		return uint64(c), 1
	case c == 0xfc:
		if len(b) < 3 {
			return 0, 0
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3
	case c == 0xfd:
		if len(b) < 4 {
			return 0, 0
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case c == 0xfe:
		if len(b) < 9 {
			return 0, 0
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9
	default: // 0xfb (NULL) / 0xff — not a valid length here
		return 0, 0
	}
}

// isMySQLSSLRequest reports whether a handshake-phase client packet is the
// short CLIENT_SSL request that precedes a TLS upgrade (capability flags with
// the CLIENT_SSL bit set and no username payload).
func isMySQLSSLRequest(payload []byte, length int) bool {
	if len(payload) < 4 || length > mysqlHandshakePeek {
		return false
	}
	caps := binary.LittleEndian.Uint32(payload[:4])
	return caps&clientSSLCapability != 0
}

// parseMySQLErr decodes an ERR packet: 0xff + error-code(2 LE) + optional
// '#' + 5-char SQL state + message.
func parseMySQLErr(b []byte) (int, string, string) {
	code := int(binary.LittleEndian.Uint16(b[1:3]))
	rest := b[3:]
	var sqlstate string
	if len(rest) >= 6 && rest[0] == '#' {
		sqlstate = string(rest[1:6])
		rest = rest[6:]
	}
	return code, sqlstate, string(rest[:min(len(rest), mysqlErrorPreview)])
}

// mysqlOKFields reads affected rows, skips last_insert_id, and reads status.
// The caller passes the payload after the 0x00 or 0xfe marker.
func mysqlOKFields(b []byte) (uint64, uint16, bool) {
	affected, n := mysqlLenEncInt(b)
	if n == 0 {
		return 0, 0, false
	}
	b = b[n:]
	_, n = mysqlLenEncInt(b)
	if n == 0 || len(b)-n < 4 { // protocol 4.1: status flags + warnings
		return 0, 0, false
	}
	return affected, binary.LittleEndian.Uint16(b[n:]), true
}

func mysqlErrSummary(code int, msg string) string {
	if msg == "" {
		return "ERROR " + strconv.Itoa(code)
	}
	return "ERROR " + strconv.Itoa(code) + ": " + truncate(collapseWS(msg), 160)
}

// mysqlQueryPayload builds the request payload for a COM_QUERY /
// COM_STMT_PREPARE. It takes the raw payload bytes rather than a string so the
// queryCap cut (caps.go) happens BEFORE the copy: a command packet is
// materialized up to mysqlMaxPayload (4 MiB), and stringifying all of it just
// to keep the first 8 KiB would both copy and retain megabytes per entry.
func mysqlQueryPayload(q []byte, cmd string, raw *api.RawView) api.Payload {
	text, truncated := capQueryBytes(q)
	text = strings.TrimSpace(text)
	return api.Payload{
		Query:     text,
		Summary:   truncate(collapseWS(text), 160),
		Truncated: truncated,
		Raw:       raw,
		MySQL:     &api.MySQLDetail{Command: cmd},
	}
}

// mysqlCommandName renders a command byte as its wire name for the summary /
// mysql.command filter field.
func mysqlCommandName(cmd byte) string {
	switch cmd {
	case comQuit:
		return "COM_QUIT"
	case comInitDB:
		return "COM_INIT_DB"
	case comQuery:
		return "COM_QUERY"
	case comPing:
		return "COM_PING"
	case comStmtPrepare:
		return "COM_STMT_PREPARE"
	case comStmtExecute:
		return "COM_STMT_EXECUTE"
	case comStmtClose:
		return "COM_STMT_CLOSE"
	default:
		return "COM_0x" + strconv.FormatInt(int64(cmd), 16)
	}
}
