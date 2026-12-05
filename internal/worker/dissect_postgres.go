package worker

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/pablocolson/k8shark/pkg/api"
)

// pgMaxPayload bounds how much of one message payload is materialized in
// memory; anything beyond it — and every message type the dissector only
// counts or skips, like DataRow or CopyData — is discarded via io.CopyN
// rather than allocated, so a large resultset or COPY can't drive multi-MiB
// allocations against the worker's memory limit.
const pgMaxPayload = 4 << 20

// pgMaxFrame is a wire-sanity bound on the declared message length itself
// (the PostgreSQL protocol caps messages at 1 GiB): a bigger length means a
// misframed/encrypted stream (e.g. TLS), so we bail instead of discarding
// garbage forever.
const pgMaxFrame = 1 << 30

const (
	pgMaxNames        = 256
	pgMaxNameBytes    = 256
	pgMaxColumns      = 128
	pgMaxBatch        = 256
	pgMaxCycleReplies = 256

	pgParse        = "PARSE"
	pgBind         = "BIND"
	pgExecute      = "EXECUTE"
	pgDescribeStmt = "DESCRIBE STATEMENT"
	pgDescribePort = "DESCRIBE PORTAL"
	pgCloseStmt    = "CLOSE STATEMENT"
	pgClosePort    = "CLOSE PORTAL"
	pgSync         = "SYNC"
	pgSimple       = "" // simple Query has no extended operation
	pgOutOfSync    = "PostgreSQL request/response out of sync"
	pgSkipped      = "PostgreSQL skipped this operation after an error before Sync"
)

var errPGFrame = errors.New("postgres: bad frame length")

// consumePostgres dissects one direction of an AF_PACKET-discovered
// PostgreSQL connection. Thin wrapper over consumePostgresID (see conn.go).
func (p *pipeline) consumePostgres(netFlow, transport gopacket.Flow, r io.Reader, isRequest bool) {
	p.consumePostgresID(connIDFromFlows(netFlow, transport), r, isRequest)
}

// consumePostgresID dissects one direction of a PostgreSQL connection.
//
// This covers simple-query cycles and extended operations paired with their
// backend acknowledgements, results and Sync boundary.
// A TLS-wrapped connection can't be dissected by AF_PACKET and is dropped on
// the first misframe; the decrypted stream reaches here instead via eBPF (see
// tls_pipeline.go), same as HTTP.
func (p *pipeline) consumePostgresID(c connID, r io.Reader, isRequest bool) {
	r, cr := p.capture(r, p.rawScrubberFor(api.ProtocolPostgres, isRequest))
	br := bufio.NewReader(r)
	key := c.key()
	if isRequest {
		src, dst := c.endpoints()
		p.pgRequests(br, cr, key, src, dst)
		return
	}
	p.pgResponses(br, cr, c.responseFlow(api.ProtocolPostgres))
}

func (p *pipeline) pgRequests(br *bufio.Reader, cr *capReader, key connTuple, src, dst api.Endpoint) {
	// Drain leading untyped messages. These have no type byte: StartupMessage,
	// SSLRequest, CancelRequest — and with sslmode=prefer (libpq's default)
	// against a non-TLS server the client sends an SSLRequest AND then a
	// plaintext StartupMessage, i.e. TWO untyped messages before any typed one.
	if err := skipLeadingUntyped(br); err != nil {
		return
	}
	for {
		typ, payload, err := readPGMessage(br, "QPBEDC")
		if err != nil {
			return
		}
		var pl api.Payload
		d := &api.PGDetail{}
		switch typ {
		case 'Q': // Simple Query
			pl = pgQueryPayload(pgCStr(payload), rawOf(cr))
		case 'P': // Parse (extended): stmtName\0 query\0 int16 nparams [oids...]
			name, rest := pgSplitCStr(payload)
			d.Operation, d.StatementName = pgParse, pgName(name)
			pl = pgQueryPayload(pgCStr(rest), rawOf(cr))
		case 'B': // Bind: portal\0 stmt\0 param-formats param-values result-formats
			portal, stmt, params := pgParseBind(payload)
			if p.redactPGParams {
				params = redactedParams(len(params))
			}
			d.Operation, d.Portal, d.StatementName, d.Params = pgBind, pgName(portal), pgName(stmt), params
		case 'E': // Execute: portal\0 int32 maxRows
			d.Operation, d.Portal = pgExecute, pgName(pgCStr(payload))
		case 'C', 'D': // Close / Describe: 'S' or 'P' followed by the name
			if len(payload) == 0 {
				continue
			}
			switch payload[0] {
			case 'S':
				d.Operation, d.StatementName = pgDescribeStmt, pgName(pgCStr(payload[1:]))
				if typ == 'C' {
					d.Operation = pgCloseStmt
				}
			case 'P':
				d.Operation, d.Portal = pgDescribePort, pgName(pgCStr(payload[1:]))
				if typ == 'C' {
					d.Operation = pgClosePort
				}
			default:
				continue
			}
		case 'S':
			d.Operation = pgSync
		case 'X': // Terminate
			return
		default: // Flush, CopyData, startup/streaming messages, etc.
			continue
		}
		if d.Operation != pgSimple {
			pl.Postgres = d
			if pl.Summary == "" {
				pl.Summary = d.Operation
			}
			if d.Operation == pgExecute || d.Operation == pgBind {
				pl.Raw = rawOf(cr)
			}
		}
		p.enqueueRequest(key, api.ProtocolPostgres, pl, src, dst)
	}
}

// NUL cannot occur in a wire name. Use it to distinguish oversized names
// (not cached) from the valid unnamed statement or portal.
const pgUncachedName = "\x00"

func pgName(name string) string {
	if len(name) > pgMaxNameBytes {
		return pgUncachedName
	}
	return name
}

type pgStatement struct {
	query, summary string
	truncated      bool
	columns        []api.PGColumn
}

type pgPortal struct {
	statement string
	query     pgStatement
	params    []string
	columns   []api.PGColumn
}

type pgSession struct {
	statements map[string]pgStatement
	portals    map[string]pgPortal
}

// Only acknowledged operations change the cache. In particular a command
// discarded after an error cannot overwrite a statement or portal.
func (s *pgSession) acknowledge(req api.Payload, cols []api.PGColumn) {
	d := req.Postgres
	switch d.Operation {
	case pgParse:
		if d.StatementName == pgUncachedName {
			return
		}
		if _, ok := s.statements[d.StatementName]; !ok && len(s.statements) == pgMaxNames {
			clear(s.statements)
		}
		s.statements[d.StatementName] = pgStatement{query: req.Query, summary: req.Summary, truncated: req.Truncated}
	case pgBind:
		if d.Portal == pgUncachedName {
			return
		}
		if _, ok := s.portals[d.Portal]; !ok && len(s.portals) == pgMaxNames {
			clear(s.portals)
		}
		params := d.Params
		// Retaining bindings across executions needs a tighter memory budget
		// than inspecting a single Bind. Keep the existing per-value cap.
		const maxPortalParams = 128
		if len(params) > maxPortalParams {
			params = slices.Clone(params[:maxPortalParams])
		}
		s.portals[d.Portal] = pgPortal{statement: d.StatementName, query: s.statements[d.StatementName], params: params}
	case pgDescribeStmt:
		if stmt, ok := s.statements[d.StatementName]; ok {
			stmt.columns = cols
			s.statements[d.StatementName] = stmt
		}
	case pgDescribePort:
		if portal, ok := s.portals[d.Portal]; ok {
			portal.columns = cols
			s.portals[d.Portal] = portal
		}
	case pgCloseStmt:
		delete(s.statements, d.StatementName)
		for name, portal := range s.portals {
			if portal.statement == d.StatementName {
				delete(s.portals, name)
			}
		}
	case pgClosePort:
		delete(s.portals, d.Portal)
	}
}

func (s *pgSession) resolveExecute(pr *pendingReq) []api.PGColumn {
	d := pr.req.Postgres
	if portal, ok := s.portals[d.Portal]; ok {
		d.StatementName, d.Params = portal.statement, portal.params
		if portal.query.query != "" {
			pr.req.Query, pr.req.Summary, pr.req.Truncated = portal.query.query, portal.query.summary, portal.query.truncated
		}
		if portal.columns != nil {
			return portal.columns
		}
		return portal.query.columns
	}
	return nil
}

func pgOperation(pr *pendingReq) string {
	if pr.req.Postgres != nil {
		return pr.req.Postgres.Operation
	}
	return pgSimple
}

// Take only a slot whose frontend operation can produce this backend reply.
// As with the shared FIFO, do not resume pairing after an unexplained hole.
func (p *pipeline) pgTake(flow responseFlow, want ...string) (*pendingReq, string) {
	key := flow.key
	for attempt := 0; ; attempt++ {
		p.mu.Lock()
		if reason := p.unsyncedLocked(key); reason != "" {
			p.mu.Unlock()
			return nil, reason
		}
		if cs := p.conns[key]; cs != nil && len(cs.reqs) > 0 {
			pr := cs.reqs[0]
			if slices.Contains(want, pgOperation(pr)) {
				cs.reqs[0] = nil
				cs.reqs = cs.reqs[1:]
				p.releasePendingLocked(&pr.charge)
				p.mu.Unlock()
				return pr, ""
			}
			retired := p.invalidatePairingLocked(key, cs, pgOutOfSync)
			p.mu.Unlock()
			p.emitUnpairedRequests(key, retired, pgOutOfSync)
			return nil, pgOutOfSync
		}
		stream := p.pairingStreams[key]
		wait := stream == nil || stream.afPacket == 0
		p.mu.Unlock()
		if !wait || attempt >= completeResponsePairRetries {
			return nil, pairingNoRequest
		}
		time.Sleep(completeResponsePairDelay)
	}
}

// An extended-protocol error skips messages up to and including the next
// Sync. ReadyForQuery proves that Sync was processed, not that any intervening
// Execute ran. Only retire slots if we can locate that boundary.
func (p *pipeline) pgFinishSync(flow responseFlow, extended, failed bool, session *pgSession) {
	if !failed {
		if req, _ := p.peekPendingRequest(flow.key); extended || (req.Postgres != nil && req.Postgres.Operation == pgSync) {
			p.pgTake(flow, pgSync)
		}
		return
	}
	key := flow.key
	var skipped []*pendingReq
	for attempt := 0; ; attempt++ {
		p.mu.Lock()
		if p.unsyncedLocked(key) != "" {
			p.mu.Unlock()
			return
		}
		cs := p.conns[key]
		if cs != nil {
			i := slices.IndexFunc(cs.reqs, func(pr *pendingReq) bool { return pgOperation(pr) == pgSync })
			if i >= 0 {
				skipped = cs.reqs[:i:i]
				for _, pr := range cs.reqs[:i+1] {
					p.releasePendingLocked(&pr.charge)
				}
				cs.reqs[i] = nil
				cs.reqs = cs.reqs[i+1:]
				p.mu.Unlock()
				break
			}
		}
		stream := p.pairingStreams[key]
		if (stream != nil && stream.afPacket > 0) || attempt >= completeResponsePairRetries {
			var retired []*pendingReq
			if cs != nil {
				retired = p.invalidatePairingLocked(key, cs, pgOutOfSync)
			} else if stream != nil {
				stream.unsynced = pgOutOfSync
			}
			p.mu.Unlock()
			p.emitUnpairedRequests(key, retired, pgOutOfSync)
			return
		}
		p.mu.Unlock()
		time.Sleep(completeResponsePairDelay)
	}
	for j, pr := range skipped {
		switch pgOperation(pr) {
		case pgExecute:
			session.resolveExecute(pr)
			fallthrough
		case pgSimple:
			p.emitUnpairedRequest(pr, pgSkipped, p.snapshotL4(key))
		}
		skipped[j] = nil
	}
}

func (p *pipeline) pgResponses(br *bufio.Reader, cr *capReader, flow responseFlow) {
	// SSLRequest's plaintext refusal is a single byte, not a typed message.
	if lead, _ := br.Peek(2); len(lead) == 2 && lead[0] == 'N' && lead[1] != 0 {
		_, _ = br.Discard(1)
	}
	if err := skipLeadingUntyped(br); err != nil {
		return
	}
	session := pgSession{statements: map[string]pgStatement{}, portals: map[string]pgPortal{}}
	rows := 0
	var failed, syncFailed, extended, authenticating bool
	var cols []api.PGColumn
	var batch pgReply
	var replies []pgReply
	emit := func(r pgReply, tx string) {
		r.payload.Postgres.TxStatus = tx
		if r.request != nil {
			p.emitPair(flow.key, r.request, pendingResp{payload: r.payload, status: r.status})
		} else {
			p.emitUnpairedResponse(flow, pendingResp{payload: r.payload, status: r.status}, r.reason)
		}
	}
	flush := func(tx string) {
		for _, r := range replies {
			emit(r, tx)
		}
		clear(replies)
		replies = replies[:0]
	}
	for {
		// DataRow ('D') is only counted, so its payload — the bulk of a big
		// resultset — is discarded without allocating.
		typ, payload, err := readPGMessage(br, "TZCE")
		if err != nil {
			flush("")
			if batch.payload.Postgres != nil {
				emit(batch, "")
			}
			return
		}
		switch typ {
		case 'R': // Authentication: its ReadyForQuery isn't a client command
			authenticating = true
		case '1', '2', '3':
			var ops []string
			switch typ {
			case '1':
				ops = []string{pgParse}
			case '2':
				ops = []string{pgBind}
			case '3':
				ops = []string{pgCloseStmt, pgClosePort}
			}
			if pr, _ := p.pgTake(flow, ops...); pr != nil {
				extended = true
				session.acknowledge(pr.req, nil)
			}
		case 'T', 'n': // RowDescription / NoData, also terminal replies to Describe
			description := pgParseRowDescription(payload)
			if req, _ := p.peekPendingRequest(flow.key); batch.payload.Postgres == nil && req.Postgres != nil &&
				(req.Postgres.Operation == pgDescribeStmt || req.Postgres.Operation == pgDescribePort) {
				if pr, _ := p.pgTake(flow, pgDescribeStmt, pgDescribePort); pr != nil {
					extended = true
					session.acknowledge(pr.req, description)
				}
			} else {
				cols = description
			}
		case 'D': // DataRow
			rows++
		case 'Z': // ReadyForQuery: 1-byte transaction status (I|T|E)
			tx := ""
			if len(payload) == 1 && strings.ContainsRune("ITE", rune(payload[0])) {
				tx = string(payload[0])
			}
			if authenticating {
				authenticating = false
			} else if batch.payload.Postgres != nil {
				emit(batch, tx)
				batch = pgReply{}
			} else {
				flush(tx)
				if !syncFailed { // ErrorResponse already consumed the Sync
					p.pgFinishSync(flow, extended, failed, &session)
				}
			}
			failed, syncFailed, extended, rows, cols = false, false, false, 0, nil
			if tx != "T" {
				clear(session.portals)
			}
		case 'C', 'E', 'I', 's':
			if authenticating || failed {
				continue
			}
			r := pgOutcome(typ, payload, rows, cols, rawOf(cr))
			rows, cols = 0, nil
			if batch.payload.Postgres != nil {
				batch.addStatement(r)
				continue
			}
			switch typ {
			case 'E':
				r.request, r.reason = p.pgTake(flow, pgSimple, pgParse, pgBind, pgExecute,
					pgCloseStmt, pgClosePort, pgDescribeStmt, pgDescribePort, pgSync)
			case 's':
				r.request, r.reason = p.pgTake(flow, pgExecute)
			default:
				r.request, r.reason = p.pgTake(flow, pgSimple, pgExecute)
			}
			if r.request == nil || pgOperation(r.request) == pgSimple {
				if r.request != nil {
					delete(session.statements, "") // simple Query destroys the unnamed statement
					delete(session.portals, "")
				}
				batch.request, batch.reason = r.request, r.reason
				batch.addStatement(r)
				continue
			}
			switch pgOperation(r.request) {
			case pgExecute:
				described := session.resolveExecute(r.request)
				if r.payload.Postgres.Columns == nil {
					r.payload.Postgres.Columns = described
				}
			case pgParse:
				if r.request.req.Postgres.StatementName == "" {
					delete(session.statements, "")
				}
			case pgBind:
				r.request.req.Postgres.Params = nil
				if r.request.req.Postgres.Portal == "" {
					delete(session.portals, "")
				}
			}
			extended, syncFailed = true, pgOperation(r.request) == pgSync
			failed = typ == 'E' && !syncFailed
			if len(replies) == pgMaxCycleReplies {
				// A client can issue unlimited Flush/Execute without Sync.
				// Keep the results, but don't guess a transaction status.
				flush("")
			}
			replies = append(replies, r)
		}
	}
}

type pgReply struct {
	request *pendingReq
	reason  string
	payload api.Payload
	status  string
}

func pgOutcome(typ byte, b []byte, rows int, cols []api.PGColumn, raw *api.RawView) pgReply {
	d := &api.PGDetail{Columns: cols}
	pl := api.Payload{RowCount: rows, Raw: raw, Postgres: d}
	status := "success"
	switch typ {
	case 'C':
		d.Tag = truncate(pgCStr(b), 160)
		pl.Summary = d.Tag
		d.RowsAffected = pgAffectedRows(d.Tag)
		if rows > 0 {
			pl.Summary += " (" + strconv.Itoa(rows) + " rows)"
		}
	case 'E':
		d.Error = pgParseError(b)
		pl.Summary, status = pgErrorSummary(d.Error), "error"
	case 'I':
		pl.Summary = "empty query"
	case 's':
		pl.Summary = "portal suspended (" + strconv.Itoa(rows) + " rows)"
	}
	return pgReply{payload: pl, status: status}
}

func pgAffectedRows(tag string) int {
	cmd, _, _ := strings.Cut(tag, " ")
	switch cmd {
	case "INSERT", "UPDATE", "DELETE", "MERGE", "COPY", "MOVE":
		i := strings.LastIndexByte(tag, ' ')
		rows, err := strconv.Atoi(tag[i+1:])
		if err == nil && rows > 0 {
			return rows
		}
	}
	return 0
}

// Display is capped, but every statement still contributes to the outcome.
func (r *pgReply) addStatement(next pgReply) {
	pl := &r.payload
	if pl.Postgres == nil {
		pl.Postgres = &api.PGDetail{}
		r.status = "success"
	}
	d, n := pl.Postgres, next.payload.Postgres
	d.ResultCount++
	pl.RowCount += next.payload.RowCount
	d.RowsAffected += n.RowsAffected
	pl.Raw = next.payload.Raw
	if n.Columns != nil {
		d.Columns = n.Columns
	}
	if n.Error != nil {
		d.Error, r.status = n.Error, "error"
	}
	if len(d.Results) < pgMaxBatch {
		result := api.PGResult{Tag: n.Tag, RowsReturned: next.payload.RowCount, RowsAffected: n.RowsAffected}
		if n.Error != nil {
			result.SQLState = n.Error.Code
		}
		d.Results = append(d.Results, result)
		if n.Tag != "" {
			d.Tag = pgJoinSummary(d.Tag, n.Tag)
		}
		pl.Summary = truncate(pgJoinSummary(pl.Summary, next.payload.Summary), 160)
	}
}

func pgJoinSummary(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// readPGMessage reads one typed message: 1 type byte + int32 length (incl. the
// length field) + payload. Only messages whose type byte appears in want get
// their payload materialized (bounded at pgMaxPayload, remainder discarded);
// any other type returns a nil payload after discarding it, so a huge DataRow
// or CopyData never allocates.
func readPGMessage(br *bufio.Reader, want string) (byte, []byte, error) {
	typ, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	if length < 4 || length-4 > pgMaxFrame {
		return 0, nil, errPGFrame
	}
	n := int64(length - 4)
	if !strings.ContainsRune(want, rune(typ)) {
		if _, err := io.CopyN(io.Discard, br, n); err != nil {
			return 0, nil, err
		}
		return typ, nil, nil
	}
	take := n
	if take > pgMaxPayload {
		take = pgMaxPayload
	}
	payload := make([]byte, take)
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	if _, err := io.CopyN(io.Discard, br, n-take); err != nil {
		return 0, nil, err
	}
	return typ, payload, nil
}

// peekUntyped reports whether the next message is an untyped (startup-class)
// message. Those begin with a 4-byte length whose high byte is 0 for any
// realistic size; typed messages begin with an ASCII letter.
func peekUntyped(br *bufio.Reader) (bool, error) {
	b, err := br.Peek(1)
	if err != nil {
		return false, err
	}
	return b[0] == 0, nil
}

func skipUntyped(br *bufio.Reader) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return err
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	if length < 4 || length-4 > pgMaxFrame {
		return errPGFrame
	}
	_, err := io.CopyN(io.Discard, br, int64(length-4))
	return err
}

// skipLeadingUntyped consumes every consecutive untyped (startup-class) message
// at the head of the stream, stopping at the first typed message.
func skipLeadingUntyped(br *bufio.Reader) error {
	for {
		untyped, err := peekUntyped(br)
		if err != nil {
			return err
		}
		if !untyped {
			return nil
		}
		if err := skipUntyped(br); err != nil {
			return err
		}
	}
}

// pgQueryPayload builds the request payload for one Query/Execute. The query
// text is capped at queryCap (caps.go) BEFORE it is retained or whitespace-
// collapsed: readPGMessage materializes up to pgMaxPayload (4 MiB) of a
// Query/Parse message, and without this cap all of it would stay alive in the
// hub's ring buffer — and be walked again by collapseWS — for a statement whose
// interesting part is its first line.
func pgQueryPayload(q string, raw *api.RawView) api.Payload {
	q, truncated := capQuery(strings.TrimSpace(q))
	return api.Payload{Query: q, Summary: truncate(collapseWS(q), 160), Raw: raw, Truncated: truncated}
}

// pgMaxBindParams caps how many bind parameters we parse from one Bind message,
// so a misframed/garbled length can't drive a huge allocation.
const pgMaxBindParams = 1 << 16

// pgParseBind extracts the portal name, prepared-statement name and rendered
// parameter values from a Bind message payload. Text params are rendered as-is,
// binary params as "\x<hex>"; NULL params as "(null)". It is fully
// bounds-checked and never panics on a short/garbled payload.
// redactedParams returns n placeholder values, used in place of a Bind
// message's actual parameter values when redactPGParams is on. Bind params
// are positional (no name attached at the wire level, unlike an HTTP header
// or query param), so there is no way to redact only the sensitive ones —
// this is deliberately all-or-nothing. The count is preserved rather than
// collapsing to a single marker so "this call bound 3 params" stays visible.
func redactedParams(n int) []string {
	if n == 0 {
		return nil
	}
	out := make([]string, n)
	for i := range out {
		out[i] = redactedValue
	}
	return out
}

func pgParseBind(b []byte) (portal, stmt string, params []string) {
	portal, b = pgSplitCStr(b)
	stmt, b = pgSplitCStr(b)
	// Parameter format codes (int16 count, then that many int16 codes).
	if len(b) < 2 {
		return
	}
	nfmt := int(binary.BigEndian.Uint16(b[:2]))
	b = b[2:]
	formats := make([]int, 0, nfmt)
	for i := 0; i < nfmt; i++ {
		if len(b) < 2 {
			return
		}
		formats = append(formats, int(binary.BigEndian.Uint16(b[:2])))
		b = b[2:]
	}
	// Parameter values.
	if len(b) < 2 {
		return
	}
	nparams := int(binary.BigEndian.Uint16(b[:2]))
	b = b[2:]
	if nparams > pgMaxBindParams {
		return
	}
	params = make([]string, 0, nparams)
	for i := 0; i < nparams; i++ {
		if len(b) < 4 {
			return portal, stmt, params
		}
		plen := int32(binary.BigEndian.Uint32(b[:4]))
		b = b[4:]
		if plen < 0 { // -1 = SQL NULL
			params = append(params, "(null)")
			continue
		}
		if int(plen) > len(b) {
			return portal, stmt, params
		}
		val := b[:plen]
		b = b[plen:]
		isBinary := false
		switch {
		case nfmt == 1:
			isBinary = formats[0] == 1
		case i < nfmt:
			isBinary = formats[i] == 1
		}
		if isBinary {
			params = append(params, truncate("\\x"+hex.EncodeToString(val), 256))
		} else {
			params = append(params, truncate(string(val), 256))
		}
	}
	return portal, stmt, params
}

// pgParseRowDescription decodes a RowDescription ('T') into typed columns.
func pgParseRowDescription(b []byte) []api.PGColumn {
	if len(b) < 2 {
		return nil
	}
	n := min(int(binary.BigEndian.Uint16(b[:2])), pgMaxColumns)
	b = b[2:]
	if n <= 0 {
		return nil
	}
	cols := make([]api.PGColumn, 0, n)
	for i := 0; i < n; i++ {
		name, rest := pgSplitCStr(b)
		b = rest
		// tableOID(4) colAttr(2) typeOID(4) typeSize(2) typeMod(4) format(2)
		if len(b) < 18 {
			return cols
		}
		typeOID := int(binary.BigEndian.Uint32(b[6:10]))
		b = b[18:]
		cols = append(cols, api.PGColumn{Name: strings.Clone(truncate(name, pgMaxNameBytes)), TypeOID: typeOID, Type: pgTypeName(typeOID)})
	}
	return cols
}

// pgParseError decodes an ErrorResponse payload into bounded display fields.
func pgParseError(b []byte) *api.PGError {
	e := &api.PGError{}
	rest := b
	for len(rest) > 0 && rest[0] != 0 {
		ft := rest[0]
		val, r := pgSplitCStr(rest[1:])
		rest = r
		val = strings.Clone(truncate(val, 1024))
		switch ft {
		case 'S', 'V': // Severity (V is the non-localized form)
			if e.Severity == "" {
				e.Severity = val
			}
		case 'C':
			e.Code = val
		case 'M':
			e.Message = val
		case 'D':
			e.Detail = val
		case 'H':
			e.Hint = val
		case 'W':
			e.Where = val
		}
	}
	return e
}

// pgTypeName resolves common PostgreSQL type OIDs to names.
func pgTypeName(oid int) string {
	switch oid {
	case 16:
		return "bool"
	case 17:
		return "bytea"
	case 18:
		return "char"
	case 19:
		return "name"
	case 20:
		return "int8"
	case 21:
		return "int2"
	case 23:
		return "int4"
	case 25:
		return "text"
	case 26:
		return "oid"
	case 114:
		return "json"
	case 700:
		return "float4"
	case 701:
		return "float8"
	case 1042:
		return "bpchar"
	case 1043:
		return "varchar"
	case 1082:
		return "date"
	case 1083:
		return "time"
	case 1114:
		return "timestamp"
	case 1184:
		return "timestamptz"
	case 1700:
		return "numeric"
	case 2950:
		return "uuid"
	case 3802:
		return "jsonb"
	default:
		return ""
	}
}

// pgCStr returns the first null-terminated string in b (or all of b).
func pgCStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// pgSplitCStr splits b at the first NUL into (string, remainder-after-NUL).
func pgSplitCStr(b []byte) (string, []byte) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return string(b), nil
	}
	return string(b[:i]), b[i+1:]
}

func pgErrorSummary(e *api.PGError) string {
	out := truncate(e.Message, 160)
	if e.Severity != "" {
		out = e.Severity + ": " + out
	}
	if e.Code != "" {
		out += " (" + e.Code + ")"
	}
	if out == "" {
		return "error"
	}
	return out
}

func collapseWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
