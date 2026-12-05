"""Plan a stable release from Git history. Remote writes are handled by CI."""
import argparse
import json
import re
import subprocess
from pathlib import Path

STABLE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SUBJECT = re.compile(r"([a-z]+)(?:\([^)]+\))?(!)?: (.+)")
BREAKING = re.compile(r"^BREAKING[ -]CHANGE: (.+)", re.MULTILINE)
RESERVATION = "k8shark CI release reservation"


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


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
        tags[tag] = git("rev-list", "-1", tag)
        if git("for-each-ref", "--format=%(contents:subject)", f"refs/tags/{tag}") == RESERVATION:
            reservations[tag] = tags[tag]

    if published - tags.keys():
        raise ValueError("A stable GitHub Release has no corresponding Git tag")
    if any(sha == head and tag in published for tag, sha in reservations.items()):
        return {"complete": True}
    pending = {tag: sha for tag, sha in reservations.items() if tag not in published}
    if len(pending) > 1:
        raise ValueError("Multiple unfinished release reservations")
    reserved = next(iter(pending), "")
    if reserved and pending[reserved] != head:
        raise ValueError(f"Finish {reserved} by rerunning CI on {pending[reserved]}")
    if not reserved and (main != head or head in tags.values()):
        return None

    history = set(git("rev-list", "HEAD").splitlines())
    previous = max(
        (tag for tag, sha in tags.items() if tag != reserved and sha in history),
        default="",
        key=lambda tag: tuple(map(int, tag[1:].split("."))),
    )
    if previous:
        baseline = previous
    else:
        # Without a tag, summarize only changes since the automation was installed.
        baseline = git("log", "--first-parent", "--diff-filter=A", "--format=%P", "--",
                       ".github/scripts/release.py").split()[0]

    groups = {"Breaking Changes": [], "Features": [], "Fixes": []}
    overrides = []
    commits = git("log", "--topo-order", "--reverse", "-z", "--format=%s%x00%b",
                  f"{baseline}..HEAD")
    if commits:
        fields = commits.rstrip("\0").split("\0")
        # A final commit without a body has an empty final field.
        if len(fields) % 2:
            fields.append("")
        for subject, body in zip(fields[::2], fields[1::2]):
            trailers = git_trailers(f"{subject}\n\n{body}")
            overrides.extend(value for key, value in trailers if key == "Release-As")
            match = SUBJECT.fullmatch(subject)
            breaking = BREAKING.findall(body)
            if breaking or (match and match[2]):
                groups["Breaking Changes"].extend(breaking or [match[3]])
            elif match and match[1] == "feat":
                groups["Features"].append(match[3])
            elif match and match[1] == "fix":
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

    if tag in aliases or (tag in tags and tag != reserved) or (reserved and tag != reserved):
        raise ValueError(f"Release version {tag} conflicts with an existing tag")

    notes = []
    for heading, items in groups.items():
        if items:
            notes.extend([f"## {heading}", "", *(f"- {item}" for item in dict.fromkeys(items)), ""])
    if not notes:
        notes.append(f"Release of commit `{head}`.")
    return {"tag": tag, "reserve": not reserved, "notes": "\n".join(notes) + "\n"}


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
