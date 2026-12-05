"""Plan a stable release from Git history. Remote writes are handled by CI."""
import argparse
import json
import re
import subprocess
from pathlib import Path

STABLE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SUBJECT = re.compile(r"([A-Za-z]+)(?:\([^)]+\))?(!)?: (.+)")
BREAKING = re.compile(r"^BREAKING[ -]CHANGE: (.+)", re.MULTILINE)
RESERVATION = "k8shark CI release reservation"
RESERVATION_SCHEMA = 1
COMMIT_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def resume(tag, head, body):
    try:
        saved = json.loads(body)
    except json.JSONDecodeError as error:
        raise ValueError(f"{tag} reservation is missing a valid saved release plan") from error
    if not (
        isinstance(saved, dict)
        and saved.get("schema") == RESERVATION_SCHEMA
        and saved.get("tag") == tag
        and saved.get("head") == head
        and isinstance(saved.get("previous"), str)
        and (not saved["previous"] or STABLE.fullmatch(saved["previous"]))
        and isinstance(saved.get("baseline"), str)
        and (COMMIT_SHA.fullmatch(saved["baseline"]) or not (saved["baseline"] or saved["previous"]))
        and isinstance(saved.get("notes"), str)
        and saved["notes"].strip()
    ):
        raise ValueError(f"{tag} reservation has an invalid or unsupported saved release plan")
    return {"tag": tag, "notes": saved["notes"]}


def plan(published, main):
    head = git("rev-parse", "HEAD")
    tags = {}
    reservations = {}
    aliases = set()
    for tag in git("tag", "--list", "v*").splitlines():
        # Docker's SemVer metadata drops build metadata.
        base, _, _ = tag.partition("+")
        if not STABLE.fullmatch(base):
            continue
        if tag != base:
            aliases.add(base)
            continue
        ref = f"refs/tags/{tag}"
        tags[tag] = git("rev-parse", "--verify", f"{ref}^{{commit}}")
        kind, _, message = git("for-each-ref", "--format=%(objecttype)%0a%(contents)", ref).partition("\n")
        subject, _, body = message.partition("\n")
        if kind == "tag" and subject == RESERVATION:
            reservations[tag] = body.strip()

    if published - tags.keys():
        raise ValueError("A stable GitHub Release has no corresponding Git tag")
    if any(tags[tag] == head and tag in published for tag in reservations):
        return {"complete": True}
    pending = reservations.keys() - published
    if len(pending) > 1:
        raise ValueError("Multiple unfinished release reservations")
    if pending:
        reserved = next(iter(pending))
        if tags[reserved] != head:
            raise ValueError(f"Finish {reserved} by rerunning CI on {tags[reserved]}")
        if reserved in aliases:
            raise ValueError(f"Release version {reserved} conflicts with an existing tag")
        return resume(reserved, head, reservations[reserved])
    if main != head or head in tags.values():
        return None

    history = set(git("rev-list", "HEAD").splitlines())
    previous = max(
        (tag for tag, sha in tags.items() if sha in history),
        default="",
        key=lambda tag: tuple(map(int, tag[1:].split("."))),
    )
    if previous:
        baseline = tags[previous]
    else:
        # Without a tag, summarize only changes since the automation was installed.
        installation = git("log", "-1", "--first-parent", "--diff-filter=A",
                           "--format=%H %P", "--", ".github/scripts/release.py")
        if not installation:
            raise ValueError("Cannot locate the installation commit for release bootstrap")
        baseline = installation.partition(" ")[2].partition(" ")[0]

    groups = {"Breaking Changes": [], "Features": [], "Fixes": []}
    overrides = []
    commit_range = f"{baseline}..{head}" if baseline else head
    commits = git("log", "--topo-order", "--reverse", "-z", "--format=%s%x00%b", commit_range)
    if commits:
        fields = commits.rstrip("\0").split("\0")
        # A final commit without a body has an empty final field.
        if len(fields) % 2:
            fields.append("")
        for subject, body in zip(fields[::2], fields[1::2]):
            trailers = git_trailers(f"{subject}\n\n{body}")
            overrides.extend(value for key, value in trailers if key == "Release-As")
            match = SUBJECT.fullmatch(subject)
            kind = match[1].lower() if match else ""
            breaking = BREAKING.findall(body)
            if breaking or (match and match[2]):
                groups["Breaking Changes"].extend(breaking or [match[3]])
            elif kind == "feat":
                groups["Features"].append(match[3])
            elif kind == "fix":
                groups["Fixes"].append(match[3])

    if len(overrides) > 1 or any(not STABLE.fullmatch(tag) for tag in overrides):
        raise ValueError("Use one Release-As trailer with a stable vMAJOR.MINOR.PATCH tag")

    if previous:
        major, minor, patch = map(int, previous[1:].split("."))
        if groups["Breaking Changes"]:
            minimum = (major + 1, 0, 0)
        elif groups["Features"]:
            minimum = (major, minor + 1, 0)
        else:
            minimum = (major, minor, patch + 1)
    else:
        minimum = None

    if overrides:
        tag = overrides[0]
        if minimum and tuple(map(int, tag[1:].split("."))) < minimum:
            raise ValueError(f"{tag} is below the required bump from {previous}")
    elif minimum and any(groups.values()):
        tag = "v" + ".".join(map(str, minimum))
    else:
        return None

    if tag in aliases or tag in tags:
        raise ValueError(f"Release version {tag} conflicts with an existing tag")

    notes = []
    for heading, items in groups.items():
        if items:
            notes.extend([f"## {heading}", "", *(f"- {item}" for item in dict.fromkeys(items)), ""])
    if not notes:
        notes.append(f"Release of commit `{head}`.")
    snapshot = {
        "schema": RESERVATION_SCHEMA,
        "tag": tag,
        "head": head,
        "baseline": baseline,
        "previous": previous,
        "notes": "\n".join(notes) + "\n",
    }
    return {"tag": tag, "notes": snapshot["notes"],
            "reservation": f"{RESERVATION}\n\n{json.dumps(snapshot)}"}


def git_trailers(message):
    output = subprocess.check_output(["git", "interpret-trailers", "--parse"],
                                     input=message, text=True)
    return [line.split(": ", 1) for line in output.splitlines() if ": " in line]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--releases", type=Path, required=True, help="Paginated GitHub releases JSON")
    parser.add_argument("--main", required=True, help="Current remote main commit")
    args = parser.parse_args()
    published = {
        release["tag_name"] for page in json.loads(args.releases.read_text())
        for release in page if STABLE.fullmatch(release["tag_name"]) and not release["draft"]
    }
    print(json.dumps(plan(published, args.main)))
