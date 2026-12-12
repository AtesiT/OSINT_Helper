"""GitHub public API source.

Works without a token (60 req/h). With ``GITHUB_TOKEN`` it runs at 5000 req/h and
can read organisations the token can see. Both modes are reported explicitly:
the coverage report says whether the quota-limited path was used, because
"we only saw the first page" is a coverage fact, not a footnote.
"""

from __future__ import annotations

from typing import Any

from ..errors import RateLimited, SourceFailure
from ..models import Kind, Selector
from .base import Record, RequestInfo, Source, SourceRun
from .registry import register

API = "https://api.github.com"


class GithubUserSource(Source):
    name = "github"
    title = "GitHub profile & repos"
    description = "Public profile, org memberships and top repositories for a handle."
    kinds = (Kind.USERNAME,)
    credentials = ()
    typical_yield = 2
    homepage = "https://api.github.com"

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        handle = selector.value
        token = ctx.credential("GITHUB_TOKEN")
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        def get(path: str, *, optional: bool = False) -> Any:
            url = f"{API}{path}"
            try:
                resp = ctx.http.get(url, headers=headers)
            except RateLimited as exc:
                # Re-raise with the quota detail humans actually need, preserving
                # the original retry hint so backoff still works.
                raise RateLimited(
                    "GitHub rate limit hit"
                    + ("" if token else " (set GITHUB_TOKEN for 5000 req/h instead of 60)"),
                    retry_after=exc.retry_after,
                ) from exc
            except SourceFailure:
                if optional:
                    return None
                raise
            out.saw(
                RequestInfo(
                    query=f"GET {path}",
                    endpoint=url,
                    http_status=resp.status,
                    response_sha256=resp.sha256,
                    response_bytes=len(resp.body),
                    raw=resp.body,
                )
            )
            return resp.json()

        profile = get(f"/users/{handle}")
        if profile is None or "login" not in profile:
            raise SourceFailure(f"GitHub returned no profile for {handle}")

        out.add(
            Record(
                Kind.USERNAME,
                profile["login"],
                label=profile.get("name") or profile["login"],
                attributes={
                    "source": "github",
                    "html_url": profile.get("html_url"),
                    "company": profile.get("company"),
                    "location": profile.get("location"),
                    "blog": profile.get("blog"),
                    "twitter": profile.get("twitter_username"),
                    "bio": profile.get("bio"),
                    "public_repos": profile.get("public_repos"),
                    "followers": profile.get("followers"),
                    "created_at": profile.get("created_at"),
                },
            )
        )

        if profile.get("email"):
            out.add(Record(Kind.EMAIL, profile["email"], label="public profile email", attributes={"source": "github"}))

        repos = get(f"/users/{handle}/repos?per_page=100&sort=updated", optional=True) or []
        if isinstance(repos, list):
            # Forks are other people's projects with someone else's commits.
            # Listing them as "this handle's work" is a classic misattribution.
            own = [r for r in repos if not r.get("fork")]
            for repo in own[:20]:
                if repo.get("homepage"):
                    out.add(
                        Record(
                            Kind.URL,
                            repo["homepage"],
                            label=f"homepage of {repo.get('name')}",
                            attributes={"source": "github", "repo": repo.get("name")},
                        )
                    )
                if repo.get("description"):
                    out.add(
                        Record(
                            Kind.UNKNOWN,
                            f"repo:{repo.get('full_name')}",
                            label=repo.get("description") or "",
                            attributes={"source": "github", "stars": repo.get("stargazers_count")},
                        )
                    )

        orgs = get(f"/users/{handle}/orgs", optional=True) or []
        if isinstance(orgs, list):
            for org in orgs:
                out.add(
                    Record(
                        Kind.ORG,
                        org.get("login", ""),
                        label=org.get("description") or "GitHub organisation",
                        attributes={"source": "github", "html_url": org.get("html_url")},
                    )
                )


class GithubOrgSource(Source):
    name = "github-org"
    title = "GitHub organisation members"
    description = "Public members and repositories of a GitHub organisation."
    kinds = (Kind.ORG, Kind.USERNAME)
    typical_yield = 3

    def run(self, selector: Selector, ctx: Any, out: SourceRun) -> None:
        org = selector.value
        token = ctx.credential("GITHUB_TOKEN")
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        def get(path: str) -> Any:
            resp = ctx.http.get(f"{API}{path}", headers=headers)
            out.saw(
                RequestInfo(
                    query=f"GET {path}",
                    endpoint=f"{API}{path}",
                    http_status=resp.status,
                    response_sha256=resp.sha256,
                    response_bytes=len(resp.body),
                    raw=resp.body,
                )
            )
            return resp.json()

        meta = get(f"/orgs/{org}")
        if not isinstance(meta, dict) or "login" not in meta:
            raise SourceFailure(f"GitHub has no organisation named {org}")
        out.add(
            Record(
                Kind.ORG,
                meta["login"],
                label=meta.get("name") or meta["login"],
                attributes={
                    "source": "github",
                    "blog": meta.get("blog"),
                    "location": meta.get("location"),
                    "email": meta.get("email"),
                    "twitter": meta.get("twitter_username"),
                    "public_repos": meta.get("public_repos"),
                },
            )
        )
        if meta.get("email"):
            out.add(Record(Kind.EMAIL, meta["email"], label="organisation email", attributes={"source": "github"}))
        if meta.get("blog"):
            out.add(Record(Kind.URL, meta["blog"], label="organisation site", attributes={"source": "github"}))

        members = get(f"/orgs/{org}/public_members?per_page=100") or []
        if isinstance(members, list):
            for m in members:
                out.add(Record(Kind.USERNAME, m.get("login", ""), label="public member", attributes={"source": "github"}))


register(GithubUserSource)
register(GithubOrgSource)
