"""Every GitHub and GitLab token shape is masked; ordinary text is not.

Token values are assembled here so that no scanner reads this file as holding
real credentials. Shapes follow GitHub's "About authentication to GitHub" and
GitLab's token overview and routable token design documents.
"""

import pytest

from argus.audit.secrets import mask_secrets, mask_secrets_in_obj

BODY = "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hL3nR6"
JWT = f"eyJ{BODY}.eyJ{BODY}_x-y.{BODY}-_z"

GITHUB = {
    "personal": "ghp_" + BODY,
    "oauth": "gho_" + BODY,
    "fine-grained": "github_pat_" + BODY[:22] + "_" + BODY + BODY[:23],
    "app-user": "ghu_" + BODY,
    "app-refresh": "ghr_" + BODY + BODY,
    "app-installation-opaque": "ghs_" + BODY,
    "app-installation-jwt": "ghs_123456_" + JWT,
    "cut-short": "ghs_" + BODY[:20],
}
GITLAB_PREFIXES = (
    "glpat", "gloas", "gldt", "glrt", "glrtr", "glcbt", "gljsrt", "glptt",
    "glft", "glimt", "glagent", "glwt", "glsoat", "glffct", "glhcat",
)
GITLAB = {
    **{prefix: f"{prefix}-{BODY[:20]}" for prefix in GITLAB_PREFIXES},
    "routable": f"glpat-{BODY}_-x.01.0w1234567",
    "routable-one-dot": f"glpat-{BODY}.0w1234567",
    "runner-routable": f"glrt-t1_{BODY}.01.0w1234567",
    "job-partitioned": f"glcbt-64_{BODY}",
    "job-jwt": f"glcbt-{JWT}",
}
TOKENS = [pytest.param(v, id=k) for k, v in {**GITHUB, **GITLAB}.items()]


@pytest.mark.parametrize("token", TOKENS)
@pytest.mark.parametrize("template", [
    "{}", "auth failed for {}.", "value '{}' rejected", "?t=%3D{}&x=1",
])
def test_token_is_masked_whole(token, template):
    masked = mask_secrets(template.format(token))

    assert masked == template.format("<REDACTED>")


def test_masked_inside_structures():
    token = GITHUB["app-installation-jwt"]

    assert mask_secrets_in_obj({"a": [f"use {token}"]}) == {"a": ["use <REDACTED>"]}


def test_gitlab_session_cookie():
    cookie = "Cookie: _gitlab_session=0123456789abcdef; theme=dark"

    assert mask_secrets(cookie) == "Cookie: _gitlab_session=<REDACTED>; theme=dark"


@pytest.mark.parametrize("text", [
    "highs_count=3 highs_2024_total=9 sighs_and_laughs",
    "ghs_ is the installation token prefix; so is glpat-",
    "glft-sized glrt-config gldt-notes",
    "commit 3f786850e387550fdab836ed7e6dc881de23001b",
    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "ghcr.io/owner/image:1.0 https://gitlab.com/group/project/-/issues/1",
    "single-pattern-glossary and angle-bracket-handling",
])
def test_ordinary_text_is_kept(text):
    assert mask_secrets(text) == text
