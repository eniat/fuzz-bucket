import os
import re
import shutil
import sys
import threading
from typing import Any, Literal, TextIO

# Visual layer: colour, an ASCII banner and a thread safe live progress bar.
# Everything degrades to plain text when output is not a TTY or when disabled,
# so piped/CI output stays clean and nothing here touches detection logic.

_COLOR = False
_PROGRESS = False
_BANNER = True
_VERBOSE = False
_ACTIVE = None  # the Progress bar currently owning the line, if any

CODES = {
    "reset": "\x1b[0m",
    "bold": "\x1b[1m",
    "dim": "\x1b[2m",
    "red": "\x1b[31m",
    "green": "\x1b[32m",
    "yellow": "\x1b[33m",
    "blue": "\x1b[34m",
    "magenta": "\x1b[35m",
    "cyan": "\x1b[36m",
    "grey": "\x1b[90m",
}


# Control characters, our own colour codes aside (others could hide text)
_CONTROL = re.compile("(" + "|".join(re.escape(code) for code in CODES.values()) + r")|[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def plain(text: Any, colour: bool = False) -> str:
    """
        Text that is safe to print. URLs, parameter names and errors come from
        the target, which could otherwise move the cursor, retitle the window
        or rewrite what is on the screen. colour=True keeps our colours.
    """
    return _CONTROL.sub(lambda m: m.group(1) if colour and m.group(1) else "?", str(text))


def _auto_color(stream: TextIO) -> bool:
    # Respect the NO_COLOR convention and only colour a real terminal
    if os.environ.get("NO_COLOR") is not None:
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def configure(color: bool | None = None, progress: bool | None = None, banner: bool = True, verbose: bool = False,
              stream: TextIO | None = None) -> None:
    """
        Decide colour/progress/banner/verbose once, from CLI flags and whether
        stdout is a terminal. color/progress None means auto-detect.
    """
    global _COLOR, _PROGRESS, _BANNER, _VERBOSE
    stream = stream or sys.stdout
    isatty = bool(getattr(stream, "isatty", lambda: False)())

    _COLOR = _auto_color(stream) if color is None else bool(color)
    _PROGRESS = isatty if progress is None else bool(progress)
    _BANNER = bool(banner) and isatty
    _VERBOSE = bool(verbose)


def is_verbose() -> bool:
    return _VERBOSE


def verbose(text: str) -> None:
    """
        Print only when -v/--verbose is on (routed above any active bar).
    """
    if _VERBOSE:
        emit(plain(text, colour=True))


def color_enabled() -> bool:
    return _COLOR


def colorize(text: str, *styles: str) -> str:
    """
        Wrap text in ANSI styles, or return it unchanged when colour is off
    """
    if not _COLOR or not styles:
        return text
    prefix = "".join(CODES.get(s, "") for s in styles)
    return f"{prefix}{text}{CODES['reset']}"


# Colour per finding type, used by the reporter
TYPE_STYLES = {
    "sqli_inj": ("red", "bold"),
    "sqli_blind": ("red", "bold"),
    "sqli_potential": ("yellow",),
    "xss_param": ("magenta", "bold"),
    "xss_form": ("magenta", "bold"),
    "xss_stored": ("magenta", "bold"),
    "xss_dom": ("magenta", "bold"),
    "path": ("red", "bold"),
    "param": ("red", "bold"),
    "interesting": ("cyan",),
    "interesting_200": ("cyan",),
}


def style_type(typ: str | None) -> tuple[str, ...]:
    return TYPE_STYLES.get((typ or "").lower(), ("yellow",))


# Compact fallback wordmark for narrow terminals.
_WORDMARK = "F U Z Z B U C K E T"
_RULE = "=" * 52
_TAGLINE = "AUTOMATED WEB SCANNER / FUZZER"


# Exact logo colours (green goblin, amber bucket), matched to the project artwork
_ART_RGB = {"g": (64, 200, 176), "a": (248, 128, 24)}


def _colour_art_line(chars: str, cmap: str) -> str:
    """
        Colour an art row by its per-cell colour map ('g' green, 'a' amber).
        Each cell gets its own colour code, alternating the blue channel by one
        (invisible), so the terminal draws every character on its own column.
        Without this, terminals that draw a same-colour run as one string drift
        when braille comes from a wider fallback font (Fira Code has no braille).
    """
    if not _COLOR:
        return chars
    out = []
    coloured = False
    for i, ch in enumerate(chars):
        key = cmap[i] if i < len(cmap) else " "
        rgb = _ART_RGB.get(key)
        if ch == " " or rgb is None:
            if coloured:
                out.append(CODES["reset"])
                coloured = False
            out.append(ch)
            continue
        r, g, b = rgb
        out.append(f"\x1b[1;38;2;{r};{g};{b + (i & 1)}m{ch}")
        coloured = True
    if coloured:
        out.append(CODES["reset"])
    return "".join(out)


def _art_banner(version: str) -> str:
    """
        The FuzzBucket logo in braille: goblin, laptop and bug bucket above the
        bracketed two-colour wordmark, then a spaced tagline rule and the version.
    """
    from . import art

    width = art.BANNER_WIDTH
    out = ["\n"]
    for line, cmap in zip(art.BANNER, art.BANNER_COLOURS, strict=True):
        out.append(_colour_art_line(line, cmap))

    tag = " " + " ".join(_TAGLINE) + " "
    ver = f"v{version}"
    dashes = max(2, (width - len(tag) - len(ver) - 8) // 2)
    pad = " " * max(0, (width - len(tag) - 2 * dashes - 2 - len(ver)) // 2)
    rule = colorize("╌" * dashes, "green")
    out.append(f"{pad}{rule}{colorize(tag, 'green')}{rule}  {colorize(ver, 'grey')}")

    return "\n".join(out) + "\n"


def banner(version: str = "") -> str:
    """
        Return the FuzzBucket banner (coloured if enabled, empty if suppressed).
        Shows the full braille logo on wide terminals (94+ columns), a compact
        wordmark otherwise.
    """
    if not _BANNER:
        return ""

    cols = shutil.get_terminal_size((80, 24)).columns
    if cols >= 94:
        return _art_banner(version)

    rule = colorize(_RULE, "green")
    name = colorize("   F U Z Z ", "green", "bold") + colorize("B U C K E T", "yellow", "bold")
    sub = colorize(f"   {_TAGLINE.lower()}  v{version}".rstrip(), "grey")
    return f"\n{rule}\n{name}\n{sub}\n{rule}\n"


def print_banner(version: str = "", stream: TextIO | None = None) -> None:
    text = banner(version)
    if text:
        (stream or sys.stdout).write(text + "\n")
        (stream or sys.stdout).flush()


def emit(text: str, stream: TextIO | None = None) -> None:
    """
        Print a status line. If a progress bar owns the terminal line, print
        above it and redraw so the two never fight.
    """
    active = _ACTIVE
    if active is not None and active.enabled:
        active.log(text)
        return
    (stream or sys.stdout).write(text + "\n")
    (stream or sys.stdout).flush()


class Progress:
    """
        A single live progress bar. Thread safe: workers can log through it
        while it advances. A disabled bar is a quiet no-op.
    """

    def __init__(self, total: int, label: str = "", enabled: bool = False, stream: TextIO | None = None) -> None:
        self.total = max(0, int(total or 0))
        self.done = 0
        self.label = label
        self.enabled = bool(enabled) and self.total > 0
        self.stream = stream or sys.stdout
        self.lock = threading.RLock()

    # context manager so the active bar is always cleared on exit
    def __enter__(self) -> "Progress":
        global _ACTIVE
        _ACTIVE = self
        self._render()
        return self

    def __exit__(self, *_exc_info: Any) -> Literal[False]:
        global _ACTIVE
        self.close()
        if _ACTIVE is self:
            _ACTIVE = None
        return False

    def update(self, n: int = 1) -> None:
        with self.lock:
            self.done += n
            self._render()

    def set_label(self, label: str) -> None:
        with self.lock:
            self.label = label
            self._render()

    def log(self, msg: str) -> None:
        with self.lock:
            if self.enabled:
                self.stream.write("\r\x1b[K")
            self.stream.write(msg + "\n")
            self._render()
            self.stream.flush()

    def close(self) -> None:
        with self.lock:
            if self.enabled:
                self.stream.write("\r\x1b[K")
                self.stream.flush()

    def _render(self) -> None:
        if not self.enabled:
            return
        width = shutil.get_terminal_size((80, 20)).columns
        total = self.total or 1
        frac = max(0.0, min(1.0, self.done / total))
        suffix = f" {int(frac * 100):3d}% ({self.done}/{self.total})"

        # Give the label priority, then fit the bar in what is left
        barw = max(8, min(40, width - len(suffix) - 20))
        room = max(0, width - barw - len(suffix) - 4)
        label = (self.label or "")[:room]

        filled = int(barw * frac)
        bar = colorize("#" * filled + "-" * (barw - filled), "green")
        line = f"{label} |{bar}|{suffix}"
        self.stream.write("\r\x1b[K" + line)
        self.stream.flush()


def progress(total: int, label: str = "") -> "Progress":
    """
        Build a Progress honouring the configured enabled state
    """
    return Progress(total, label=label, enabled=_PROGRESS)
