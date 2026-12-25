"""The updater must look at this app's own repository and insist on checksums."""

from __future__ import annotations

from github_updater import UpdateCheckResult

from app._version import __version__
from app.infrastructure.updating.update_service import UpdateService


def test_preconfigured_for_this_app() -> None:
    service = UpdateService()

    assert (service.owner, service.repo) == ("reserve85", "bitwarden_2_keepass")
    assert service.current_version == __version__


def test_release_without_a_published_checksum_is_refused() -> None:
    update = UpdateCheckResult(
        has_update=True,
        latest_version="9.9.9",
        download_url="https://example.com/a.exe",
        asset_name="Bitwarden2KeePass.exe",
        sha256="a" * 64,  # GitHub's own checksum is not enough for this app
    )

    result = UpdateService().fetch_update(update)

    assert result.path == ""
    assert "do not publish" in result.error
