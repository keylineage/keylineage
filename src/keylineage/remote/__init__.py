"""The remote walk: ask each configured source host which repositories to read, and fetch them.

Nothing in this package opens a connection or holds a credential. `gh` and `glab` make the API
requests, all of them GETs to the hosts the operator listed, and `git` fetches with credentials
from a credential helper. The scan (`keylineage.scan`) imports none of this.
"""
