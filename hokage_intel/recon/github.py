"""
GitHub recon.

Three modes:
  - "user": fetch user profile + their public repos (sorted by stars)
  - "org":  fetch org profile + member list + public repos
  - "leak": run a code-search query for potentially-leaked secrets

GitHub's REST API allows 60 unauthenticated requests/hour, 5,000/hour with
a PAT. We always send the PAT if the user has set one (in Settings → Other).
The "leak" mode REQUIRES a PAT — code search is auth-only.
"""
from __future__ import annotations

from ..utils.http import http_get
from ..utils.keys import get_key
from ..utils.timing import now_iso


_BASE = "https://api.github.com"


def _auth_headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "Hokage-Intel"}
    pat = get_key("github_search")
    if pat:
        h["Authorization"] = f"Bearer {pat}"
    return h


async def lookup_user(username: str) -> dict:
    username = (username or "").strip()
    if not username:
        return {"ok": False, "error": "Empty username.", "target": username}

    headers = _auth_headers()
    user_resp = await http_get("github_search", f"{_BASE}/users/{username}", headers=headers)
    if user_resp is None:
        return {"ok": False, "target": username, "error": "Network timeout.",
                "checked_at": now_iso()}
    if user_resp.status_code == 404:
        return {"ok": False, "target": username, "error": "User not found.",
                "checked_at": now_iso()}
    if user_resp.status_code == 403:
        return {"ok": False, "target": username,
                "error": "Rate-limited (add a GitHub PAT in Settings → Other).",
                "checked_at": now_iso()}
    if user_resp.status_code != 200:
        return {"ok": False, "target": username,
                "error": f"HTTP {user_resp.status_code}",
                "checked_at": now_iso()}

    user = user_resp.json()
    repos_resp = await http_get(
        "github_search", f"{_BASE}/users/{username}/repos",
        headers=headers, params={"sort": "updated", "per_page": "30"},
    )
    repos = repos_resp.json() if repos_resp and repos_resp.status_code == 200 else []
    repos = [
        {
            "name": r.get("name"), "full_name": r.get("full_name"),
            "description": r.get("description"),
            "stars": r.get("stargazers_count"), "forks": r.get("forks_count"),
            "language": r.get("language"), "url": r.get("html_url"),
            "fork": r.get("fork"), "pushed_at": r.get("pushed_at"),
        }
        for r in repos
    ]
    repos.sort(key=lambda x: -(x.get("stars") or 0))

    return {
        "ok": True,
        "target": username,
        "kind": "user",
        "data": {
            "login": user.get("login"),
            "name": user.get("name"),
            "company": user.get("company"),
            "blog": user.get("blog"),
            "location": user.get("location"),
            "email": user.get("email"),
            "bio": user.get("bio"),
            "public_repos": user.get("public_repos"),
            "followers": user.get("followers"),
            "following": user.get("following"),
            "created_at": user.get("created_at"),
            "html_url": user.get("html_url"),
            "avatar_url": user.get("avatar_url"),
        },
        "repos": repos,
        "checked_at": now_iso(),
        "source": "GitHub API",
    }


async def search_leaks(query: str, max_results: int = 30) -> dict:
    query = (query or "").strip()
    if not query:
        return {"ok": False, "error": "Empty query.", "target": query}

    pat = get_key("github_search")
    if not pat:
        return {
            "ok": False, "target": query,
            "error": "GitHub code search requires a personal access token. "
                     "Add one in Settings → Other.",
            "needs_key": True,
            "signup_url": "https://github.com/settings/tokens",
            "checked_at": now_iso(),
        }

    resp = await http_get(
        "github_search", f"{_BASE}/search/code",
        headers=_auth_headers(),
        params={"q": query, "per_page": str(min(max_results, 100))},
    )
    if resp is None:
        return {"ok": False, "target": query,
                "error": "Network timeout.", "checked_at": now_iso()}
    if resp.status_code == 403:
        return {"ok": False, "target": query,
                "error": "Rate-limited or your PAT lacks the right scope.",
                "checked_at": now_iso()}
    if resp.status_code != 200:
        return {"ok": False, "target": query,
                "error": f"HTTP {resp.status_code}",
                "checked_at": now_iso()}

    payload = resp.json()
    items = []
    for it in (payload.get("items") or []):
        items.append({
            "name": it.get("name"),
            "path": it.get("path"),
            "repo": it.get("repository", {}).get("full_name"),
            "url": it.get("html_url"),
            "score": it.get("score"),
        })

    return {
        "ok": True, "target": query,
        "kind": "leak_search",
        "total": payload.get("total_count"),
        "count": len(items),
        "items": items,
        "checked_at": now_iso(),
        "source": "GitHub Code Search",
    }


# Common leak-search query templates, exposed for the UI to offer one-click
LEAK_QUERY_TEMPLATES = [
    {"label": "AWS Keys at Org",     "template": 'org:{org} "AKIA"'},
    {"label": "API tokens at Org",   "template": 'org:{org} "api_key=" OR "api-key:"'},
    {"label": "Slack webhooks",      "template": 'org:{org} "hooks.slack.com/services"'},
    {"label": ".env files",          "template": 'org:{org} filename:.env DB_PASSWORD'},
    {"label": "Hardcoded passwords", "template": 'org:{org} password ='},
    {"label": "Private keys",        "template": 'org:{org} "BEGIN RSA PRIVATE KEY"'},
    {"label": "JWT secrets",         "template": 'org:{org} jwt_secret OR JWT_SECRET'},
]
