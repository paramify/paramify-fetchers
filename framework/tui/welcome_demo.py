"""Standalone preview of the welcome / manifest-selector screen.

    python -m framework.tui.welcome_demo

This does not enter the real app (the 4-tab UI) — it shows the WelcomeScreen
with sample manifests so the look-and-feel can be reviewed. Discovery runs for
real (against this repo) so the verification readout has answers to reveal.
"""

from textual.app import App

from framework import api
from framework.tui import palette
from framework.tui.screens.welcome import MOCK_MANIFESTS, WelcomeScreen


class WelcomeDemo(App):
    def get_theme_variable_defaults(self) -> dict:
        return palette.THEME.variables  # the stylesheet is read before on_mount sets the theme

    def on_mount(self) -> None:
        self.register_theme(palette.THEME)
        self.theme = palette.THEME.name
        try:
            self.root_path = api.find_repo_root()
            self.catalog_data = api.catalog(self.root_path)
        except Exception:
            self.root_path = None
            self.catalog_data = None
        self.push_screen(WelcomeScreen(MOCK_MANIFESTS))


def main() -> None:
    WelcomeDemo().run()


if __name__ == "__main__":
    main()
