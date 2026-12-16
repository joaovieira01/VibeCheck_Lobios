import io
import zipfile
from urllib.request import Request

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.errors import ApiError
from app.git_archive import (
    _SafeGitRedirectHandler,
    _resolve_download_url,
    is_allowed_redirect_target,
    parse_git_repo_url,
)
from app.main import create_app


class _FakeMailer:
    def send_password_reset(self, to_email, reset_url):
        return None


class _FakeArchiveDownloader:
    def __init__(self, archive_bytes: bytes):
        self.archive_bytes = archive_bytes
        self.calls = []

    def download(self, repo, *, access_token, max_bytes, timeout_seconds):
        self.calls.append(
            {
                "repo": repo,
                "access_token": access_token,
                "max_bytes": max_bytes,
                "timeout_seconds": timeout_seconds,
            }
        )
        if len(self.archive_bytes) > max_bytes:
            raise ApiError(413, "O repositório excede o limite de tamanho configurado.")
        return self.archive_bytes


def _sample_zip(entries=None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in entries or [
            ("repo-main/src/app.py", 'SECRET_KEY = "local-example-secret"\n')
        ]:
            archive.writestr(path, content)
    return buffer.getvalue()


def _register(client: TestClient, email="git@example.com"):
    response = client.post(
        "/api/auth/register",
        json={"email": email, "password": "senha-forte-123"},
    )
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_parse_github_urls():
    parsed = parse_git_repo_url("https://github.com/Lobios/VibeCheck.git")
    assert parsed.provider == "github"
    assert parsed.project_path == "Lobios/VibeCheck"
    assert parsed.archive_url == "https://api.github.com/repos/Lobios/VibeCheck/zipball"
    assert parsed.display_name == "github.com/Lobios/VibeCheck"

    with_tree = parse_git_repo_url("https://github.com/Lobios/VibeCheck/tree/release/v1")
    assert with_tree.ref == "release/v1"
    assert (
        with_tree.archive_url
        == "https://api.github.com/repos/Lobios/VibeCheck/zipball/release%2Fv1"
    )
    assert with_tree.display_name == "github.com/Lobios/VibeCheck@release/v1"


def test_parse_gitlab_urls():
    parsed = parse_git_repo_url("https://gitlab.com/org/team/app/-/tree/main")
    assert parsed.provider == "gitlab"
    assert parsed.project_path == "org/team/app"
    assert parsed.ref == "main"
    assert (
        parsed.archive_url
        == "https://gitlab.com/api/v4/projects/org%2Fteam%2Fapp/repository/archive.zip?sha=main"
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/org/repo",
        "https://localhost/org/repo",
        "https://127.0.0.1/org/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://evil.example.com/org/repo",
        "https://user:pass@github.com/org/repo",
        "https://github.com:8443/org/repo",
        "https://github.com/org/repo?foo=bar",
        "https://github.com/only-owner",
        "https://github.com/org/../secret",
    ],
)
def test_rejects_unsafe_or_invalid_urls(bad_url):
    with pytest.raises(ApiError) as exc:
        parse_git_repo_url(bad_url)
    assert exc.value.status_code == 422


@pytest.mark.parametrize("bad_ref", ["-flag", "main..dev", "main dev", "a//b", "branch/"])
def test_rejects_unsafe_refs(bad_ref):
    with pytest.raises(ApiError) as exc:
        parse_git_repo_url("https://github.com/org/repo", ref=bad_ref)
    assert exc.value.status_code == 422


def test_redirect_handler_blocks_untrusted_hosts_and_strips_tokens():
    assert is_allowed_redirect_target("https://codeload.github.com/org/repo/zip/main")
    assert not is_allowed_redirect_target("http://codeload.github.com/org/repo")
    assert not is_allowed_redirect_target("https://169.254.169.254/metadata")

    handler = _SafeGitRedirectHandler()
    origin_req = Request(
        "https://api.github.com/repos/org/repo/zipball",
        headers={"Authorization": "Bearer secret-token", "User-Agent": "VibeCheck"},
    )
    redirected = handler.redirect_request(
        origin_req,
        None,
        302,
        "Found",
        {},
        "https://codeload.github.com/org/repo/legacy.zip/main",
    )
    assert redirected is not None
    assert "Authorization" not in redirected.headers
    assert "Authorization" not in redirected.unredirected_hdrs

    with pytest.raises(ApiError) as exc:
        handler.redirect_request(
            origin_req,
            None,
            302,
            "Found",
            {},
            "https://internal.local/secret.zip",
        )
    assert exc.value.status_code == 502


def test_git_repository_endpoint_requires_login_and_scans_repo(tmp_path):
    downloader = _FakeArchiveDownloader(_sample_zip())
    settings = Settings(
        db_path=tmp_path / "git.db",
        rate_limit_enabled=False,
        cors_origins=["http://localhost:5173"],
    )
    with TestClient(create_app(settings, _FakeMailer(), downloader)) as client:
        unauth = client.post(
            "/api/repositories/git-analyses",
            json={"repoUrl": "https://github.com/org/repo"},
        )
        assert unauth.status_code == 401

        headers = _register(client)
        response = client.post(
            "/api/repositories/git-analyses",
            headers=headers,
            json={
                "repoUrl": "https://github.com/org/repo",
                "ref": "main",
                "accessToken": "ghp_secret_value_never_persisted",
            },
        )
        assert response.status_code == 201, response.text
        data = response.json()
        assert data["analysisType"] == "repository"
        assert data["filename"] == "github.com/org/repo@main"
        assert data["filesAnalyzed"] == ["repo-main/src/app.py"]
        assert "ghp_secret_value_never_persisted" not in response.text

        listed = client.get("/api/repositories/analyses", headers=headers)
        assert listed.status_code == 200
        assert len(listed.json()) == 1
        assert listed.json()[0]["filename"] == "github.com/org/repo@main"


def test_resolve_download_url_uses_direct_archive_for_public_github():
    head_repo = parse_git_repo_url("https://github.com/Lobios/VibeCheck")
    assert (
        _resolve_download_url(head_repo, "")
        == "https://github.com/Lobios/VibeCheck/archive/HEAD.zip"
    )
    assert (
        _resolve_download_url(head_repo, "ghp_token")
        == "https://api.github.com/repos/Lobios/VibeCheck/zipball"
    )

    branch_repo = parse_git_repo_url("https://github.com/Lobios/VibeCheck", ref="main")
    assert (
        _resolve_download_url(branch_repo, "")
        == "https://github.com/Lobios/VibeCheck/archive/main.zip"
    )

    gitlab_repo = parse_git_repo_url("https://gitlab.com/org/team/app/-/tree/main")
    assert _resolve_download_url(gitlab_repo, "") == gitlab_repo.archive_url


def test_git_repository_endpoint_rejects_oversized_archive(tmp_path):
    downloader = _FakeArchiveDownloader(_sample_zip())
    settings = Settings(
        db_path=tmp_path / "git-limit.db",
        rate_limit_enabled=False,
        max_repo_zip_bytes=10,
        cors_origins=["http://localhost:5173"],
    )
    with TestClient(create_app(settings, _FakeMailer(), downloader)) as client:
        headers = _register(client, "limit@example.com")
        response = client.post(
            "/api/repositories/git-analyses",
            headers=headers,
            json={"repoUrl": "https://gitlab.com/group/app"},
        )
        assert response.status_code == 413
