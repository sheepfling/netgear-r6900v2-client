# Local research

Generated reports and locally saved pages in this directory are excluded
from Git. Treat saved pages as sensitive. Use synthetic fixtures in tests.

The registry describes actions the client successfully called. Its inputs
and outputs list the fields used by the SDK. Authentication describes the
session used for the call. The registry makes no claim about minimum access
requirements, additional actions or other firmware versions.

## Saved administration pages

Save local HTML exports under `research/pages/`. Use one folder per firmware
version if comparing exports. Run from the project root.

```sh
uv run netgear crawl research/pages --output research/pages.json
```

The crawler reads regular .htm and .html files recursively, in sorted relative
path order. Positions start at 1. Symlinks are ignored. Empty, unreadable or
oversized files (over 8 MiB) appear in `skipped` by position. If no pages can
be read the command fails and leaves the previous report unchanged.

The report retains counts and exact matches to the English topic list in
`netgear.pages.Topic` after case and whitespace normalization. Only title,
h1–h3, legend and caption text is considered. A heading provides a clue for
manual review. It cannot establish whether the firmware implements a feature.
Tables may include layout tables. Dynamic content must already be present
in the saved HTML. The command never follows links or executes scripts.

Validate saved JSON with `PageReport.model_validate_json(path.read_bytes())`
from `netgear.pages`. Raw HTML can contain passwords and session information.
Keep it local and out of Git.
