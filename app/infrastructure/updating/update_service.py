"""Update configuration of Bitwarden 2 KeePass.

The whole update flow lives in the shared ``github_updater`` package
(https://github.com/reserve85/github_updater); this module only tells it which
repository belongs to this application.

``require_published_checksum`` is the app's trust model (SECURITY.md, section 5):
a release without the sha256 of the exe in its notes is refused.
"""

from __future__ import annotations

from github_updater import UpdateService as _BaseUpdateService

from app._version import __version__


class UpdateService(_BaseUpdateService):
    """UpdateService pre-configured for Bitwarden 2 KeePass."""

    def __init__(self) -> None:
        super().__init__(
            current_version=__version__,
            owner="reserve85",
            repo="bitwarden_2_keepass",
            app_name="bitwarden2keepass",
            require_published_checksum=True,
        )


__all__ = ["UpdateService"]
