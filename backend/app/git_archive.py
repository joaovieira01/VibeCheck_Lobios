"""Download seguro de arquivos ZIP de repositórios GitHub e GitLab por URL."""

from __future__ import annotations

import re
from dataclasses import dataclass
from http.client import HTTPException
from typing import Literal, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .errors import ApiError

_ALLOWED_HOSTS = {"github.com", "gitlab.com"}
_ALLOWED_REDIRECT_HOSTS = {
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "gitlab.com",
}
_ALLOWED_REDIRECT_SUFFIXES = (".githubusercontent.com", ".gitlab.com")
_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_DOWNLOAD_CHUNK_BYTES = 64 * 1024


@dataclass(frozen=True)
class ParsedGitRepo:
    """Metadados validados de um repositório remoto e sua URL de download ZIP."""

    provider: Literal["github", "gitlab"]
    host: str
    project_path: str
    ref: str | None
    display_name: str
    archive_url: str


class ArchiveDownloader(Protocol):
    """Contrato de download de arquivo ZIP para permitir testes sem rede."""

    def download(
        self,
        repo: ParsedGitRepo,
        *,
        access_token: str | None,
        max_bytes: int,
        timeout_seconds: float,
    ) -> bytes: ...


def _validate_ref(ref: str) -> str:
    cleaned = ref.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or ".." in cleaned
        or "//" in cleaned
        or cleaned.endswith("/")
        or not _REF_PATTERN.match(cleaned)
    ):
        raise ApiError(
            422,
            "Referência Git (branch ou tag) inválida.",
        )
    return cleaned


def _validate_segments(segments: list[str]) -> list[str]:
    if not segments:
        raise ApiError(422, "Informe o caminho completo do repositório na URL.")
    for segment in segments:
        if not segment or segment in {".", ".."} or not _SEGMENT_PATTERN.match(segment):
            raise ApiError(422, "URL de repositório inválida.")
    return segments


def _strip_git_suffix(segment: str) -> str:
    return segment[:-4] if segment.casefold().endswith(".git") else segment


def parse_git_repo_url(repo_url: str, ref: str | None = None) -> ParsedGitRepo:
    """Valida URL HTTPS de repositório GitHub/GitLab e gera a URL do ZIP."""
    raw_url = repo_url.strip()
    if not raw_url:
        raise ApiError(422, "Informe a URL do repositório.")

    parsed = urlsplit(raw_url)
    if parsed.scheme.lower() != "https":
        raise ApiError(422, "A URL do repositório deve usar HTTPS.")
    if parsed.username or parsed.password:
        raise ApiError(422, "Não inclua credenciais na URL; use o campo de token opcional.")
    if parsed.port is not None:
        raise ApiError(422, "Portas personalizadas não são permitidas na URL do repositório.")
    if parsed.query or parsed.fragment:
        raise ApiError(422, "Remova parâmetros de query ou fragmentos da URL do repositório.")

    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HOSTS:
        raise ApiError(
            422,
            "Apenas repositórios públicos ou autorizados em github.com e gitlab.com são suportados.",
        )

    raw_segments = [part for part in parsed.path.split("/") if part]
    explicit_ref = _validate_ref(ref) if ref and ref.strip() else None
    url_ref: str | None = None

    if host == "github.com":
        if len(raw_segments) >= 4 and raw_segments[2] == "tree":
            project_segments = _validate_segments(raw_segments[:2])
            url_ref = _validate_ref("/".join(raw_segments[3:]))
        elif len(raw_segments) == 2:
            project_segments = _validate_segments(raw_segments)
        else:
            raise ApiError(
                422,
                "Informe uma URL do GitHub no formato https://github.com/organizacao/repositorio.",
            )
        project_segments[-1] = _strip_git_suffix(project_segments[-1])
        if not project_segments[-1]:
            raise ApiError(422, "URL de repositório GitHub inválida.")
        project_path = "/".join(project_segments)
        resolved_ref = explicit_ref or url_ref
        owner, repo_name = project_segments
        archive_url = f"https://api.github.com/repos/{owner}/{repo_name}/zipball"
        if resolved_ref:
            archive_url = f"{archive_url}/{quote(resolved_ref, safe='')}"
        provider: Literal["github", "gitlab"] = "github"
    else:
        if "/-/" in parsed.path:
            prefix_path, suffix_path = parsed.path.split("/-/", 1)
            prefix_segments = [part for part in prefix_path.split("/") if part]
            suffix_segments = [part for part in suffix_path.split("/") if part]
            if len(suffix_segments) >= 2 and suffix_segments[0] == "tree":
                url_ref = _validate_ref("/".join(suffix_segments[1:]))
            else:
                raise ApiError(
                    422,
                    "Informe uma URL do GitLab no formato https://gitlab.com/grupo/repositorio.",
                )
            project_segments = _validate_segments(prefix_segments)
        else:
            project_segments = _validate_segments(raw_segments)

        if len(project_segments) < 2 or len(project_segments) > 6:
            raise ApiError(
                422,
                "Informe uma URL do GitLab válida (ex.: https://gitlab.com/grupo/repositorio).",
            )
        project_segments[-1] = _strip_git_suffix(project_segments[-1])
        if not project_segments[-1]:
            raise ApiError(422, "URL de repositório GitLab inválida.")
        project_path = "/".join(project_segments)
        resolved_ref = explicit_ref or url_ref
        encoded_project = quote(project_path, safe="")
        archive_url = f"https://gitlab.com/api/v4/projects/{encoded_project}/repository/archive.zip"
        if resolved_ref:
            archive_url = f"{archive_url}?sha={quote(resolved_ref, safe='')}"
        provider = "gitlab"

    display_name = (
        f"{host}/{project_path}@{resolved_ref}"
        if resolved_ref
        else f"{host}/{project_path}"
    )
    return ParsedGitRepo(
        provider=provider,
        host=host,
        project_path=project_path,
        ref=resolved_ref,
        display_name=display_name,
        archive_url=archive_url,
    )


def is_allowed_redirect_target(target_url: str) -> bool:
    """Garante que redirecionamentos permaneçam em HTTPS e nos hosts confiáveis."""
    parts = urlsplit(target_url)
    if parts.scheme.lower() != "https" or parts.port is not None:
        return False
    hostname = (parts.hostname or "").lower()
    if not hostname:
        return False
    if hostname in _ALLOWED_REDIRECT_HOSTS:
        return True
    return any(hostname.endswith(suffix) for suffix in _ALLOWED_REDIRECT_SUFFIXES)


class _SafeGitRedirectHandler(HTTPRedirectHandler):
    """Bloqueia SSRF por redirecionamento e remove credenciais entre hosts distintos."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not is_allowed_redirect_target(newurl):
            raise ApiError(502, "Redirecionamento bloqueado ao baixar o repositório.")
        next_request = super().redirect_request(req, fp, code, msg, headers, newurl)
        if next_request is None:
            return None
        origin_host = (urlsplit(req.full_url).hostname or "").lower()
        target_host = (urlsplit(newurl).hostname or "").lower()
        if origin_host != target_host:
            for header_name in list(next_request.headers.keys()):
                if header_name.lower() in {"authorization", "private-token"}:
                    next_request.remove_header(header_name)
            for header_name in list(next_request.unredirected_hdrs.keys()):
                if header_name.lower() in {"authorization", "private-token"}:
                    next_request.unredirected_hdrs.pop(header_name, None)
        return next_request


def _resolve_download_url(repo: ParsedGitRepo, token: str) -> str:
    """Usa o endpoint direto de arquivo ZIP no GitHub público para evitar rate limit da API."""
    if repo.provider == "github" and not token:
        ref_part = quote(repo.ref, safe="/") if repo.ref else "HEAD"
        return f"https://github.com/{repo.project_path}/archive/{ref_part}.zip"
    return repo.archive_url


class UrllibArchiveDownloader:
    """Cliente HTTPS com proteção de redirecionamento e limite rígido de bytes."""

    def download(
        self,
        repo: ParsedGitRepo,
        *,
        access_token: str | None,
        max_bytes: int,
        timeout_seconds: float,
    ) -> bytes:
        headers = {"User-Agent": "VibeCheck-Scanner/1.0"}
        token = access_token.strip() if access_token else ""
        if repo.provider == "github" and token:
            headers["Accept"] = "application/vnd.github+json"
        if token:
            if repo.provider == "github":
                headers["Authorization"] = f"Bearer {token}"
            else:
                headers["PRIVATE-TOKEN"] = token

        download_url = _resolve_download_url(repo, token)
        opener = build_opener(_SafeGitRedirectHandler())
        request = Request(download_url, headers=headers, method="GET")
        try:
            with opener.open(request, timeout=timeout_seconds) as response:
                content_length = response.headers.get("Content-Length")
                if content_length and content_length.isdigit() and int(content_length) > max_bytes:
                    raise ApiError(413, "O repositório excede o limite de tamanho configurado.")

                chunks: list[bytes] = []
                total_read = 0
                while True:
                    chunk = response.read(_DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > max_bytes:
                        raise ApiError(
                            413,
                            "O repositório excede o limite de tamanho configurado.",
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        except ApiError:
            raise
        except HTTPError as exc:
            if exc.code == 404:
                raise ApiError(
                    404,
                    "Repositório ou branch não encontrado. Verifique a URL ou informe um token se o repositório for privado.",
                ) from None
            if exc.code in {401, 403}:
                if exc.code == 403 and (exc.headers or {}).get("X-RateLimit-Remaining") == "0":
                    raise ApiError(
                        429,
                        "Limite de requisições da plataforma Git atingido. Aguarde e tente novamente.",
                    ) from None
                raise ApiError(
                    403,
                    "Acesso negado ao repositório. Se for privado, informe um token de leitura válido.",
                ) from None
            if exc.code == 429:
                raise ApiError(
                    429,
                    "Limite de requisições da plataforma Git atingido. Aguarde e tente novamente.",
                ) from None
            raise ApiError(
                502,
                "Não foi possível baixar o repositório da plataforma Git.",
            ) from None
        except (URLError, TimeoutError, HTTPException, OSError):
            raise ApiError(
                502,
                "Não foi possível baixar o repositório da plataforma Git.",
            ) from None
