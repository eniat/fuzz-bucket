import os
import sys
import shutil
import threading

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


def _autoColor(stream):
    # Respect the NO_COLOR convention and only colour a real terminal
    if os.environ.get("NO_COLOR") is not None:
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def configure(color=None, progress=None, banner=True, verbose=False, stream=None):
    """
        Decide colour/progress/banner/verbose once, from CLI flags and whether
        stdout is a terminal. color/progress None means auto-detect.
    """
    global _COLOR, _PROGRESS, _BANNER, _VERBOSE
    stream = stream or sys.stdout
    isatty = bool(getattr(stream, "isatty", lambda: False)())

    _COLOR = _autoColor(stream) if color is None else bool(color)
    _PROGRESS = isatty if progress is None else bool(progress)
    _BANNER = bool(banner) and isatty
    _VERBOSE = bool(verbose)


def is_verbose():
    return _VERBOSE


def verbose(text):
    """
        Print only when -v/--verbose is on (routed above any active bar).
    """
    if _VERBOSE:
        emit(text)


def colorEnabled():
    return _COLOR


def colorize(text, *styles):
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


def styleType(typ):
    return TYPE_STYLES.get((typ or "").lower(), ("yellow",))


# Compact fallback wordmark for narrow terminals.
_WORDMARK = "F U Z Z B U C K E T"
_RULE = "=" * 52
_TAGLINE = "AUTOMATED WEB SCANNER / FUZZER"


def _colour_mascot_line(chars, cmap):
    """
        Colour a mascot row by its per-cell colour map ('g' green, 'a' amber),
        grouping runs so the line stays compact.
    """
    out = []
    i = 0
    n = len(chars)
    while i < n:
        ch = chars[i]
        col = cmap[i] if i < len(cmap) else " "
        j = i
        while j < n and (cmap[j] if j < len(cmap) else " ") == col:
            j += 1
        chunk = chars[i:j]
        if col == "g":
            out.append(colorize(chunk, "green"))
        elif col == "a":
            out.append(colorize(chunk, "yellow"))
        else:
            out.append(chunk)
        i = j
    return "".join(out)


def _art_banner(version):
    """
        The FuzzBucket logo: braille mascot (green goblin / amber bucket) above
        the two-colour wordmark and a bracketed tagline. Mirrors ProbeGoblin's
        braille-mascot-plus-figlet-title banner.
    """
    from ._banner_art import FUZZ_LINES, BUCKET_LINES

    width = len(FUZZ_LINES[0]) + len(BUCKET_LINES[0])
    out = ["\n"]

    try:
        from . import art
        pad = max(0, (width - art.MASCOT_WIDTH) // 2)
        for line, cmap in zip(art.MASCOT, art.MASCOT_COLOURS):
            out.append(" " * pad + _colour_mascot_line(line, cmap))
    except Exception:
        pass

    for fz, bk in zip(FUZZ_LINES, BUCKET_LINES):
        out.append(colorize(fz, "green", "bold") + colorize(bk, "yellow", "bold"))

    tag = f" {_TAGLINE} "
    dashes = max(2, (width - len(tag)) // 2)
    left = colorize("└" + "─" * (dashes - 1), "green")
    right = colorize("─" * (dashes - 1) + "┘", "yellow")
    out.append(f"{left}{colorize(tag, 'grey')}{right}  {colorize('v' + version, 'grey')}")

    return "\n".join(out) + "\n"


def banner(version="", tagline=None):
    """
        Return the FuzzBucket banner (coloured if enabled, empty if suppressed).
        Shows the full ASCII logo on wide terminals, a compact wordmark otherwise.
    """
    if not _BANNER:
        return ""

    cols = shutil.get_terminal_size((80, 24)).columns
    if cols >= 84:
        try:
            return _art_banner(version)
        except Exception:
            pass

    rule = colorize(_RULE, "green")
    name = colorize("   F U Z Z ", "green", "bold") + colorize("B U C K E T", "yellow", "bold")
    sub = colorize(f"   {_TAGLINE.lower()}  v{version}".rstrip(), "grey")
    return f"\n{rule}\n{name}\n{sub}\n{rule}\n"


def printBanner(version="", stream=None):
    text = banner(version)
    if text:
        (stream or sys.stdout).write(text + "\n")
        (stream or sys.stdout).flush()


def emit(text, stream=None):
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

    def __init__(self, total, label="", enabled=False, stream=None):
        self.total = max(0, int(total or 0))
        self.done = 0
        self.label = label
        self.enabled = bool(enabled) and self.total > 0
        self.stream = stream or sys.stdout
        self.lock = threading.RLock()

    # context manager so the active bar is always cleared on exit
    def __enter__(self):
        global _ACTIVE
        _ACTIVE = self
        self._render()
        return self

    def __exit__(self, *exc):
        global _ACTIVE
        self.close()
        if _ACTIVE is self:
            _ACTIVE = None
        return False

    def update(self, n=1):
        with self.lock:
            self.done += n
            self._render()

    def setLabel(self, label):
        with self.lock:
            self.label = label
            self._render()

    def log(self, msg):
        with self.lock:
            if self.enabled:
                self.stream.write("\r\x1b[K")
            self.stream.write(msg + "\n")
            self._render()
            self.stream.flush()

    def close(self):
        with self.lock:
            if self.enabled:
                self.stream.write("\r\x1b[K")
                self.stream.flush()

    def _render(self):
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


def progress(total, label=""):
    """
        Build a Progress honouring the configured enabled state
    """
    return Progress(total, label=label, enabled=_PROGRESS)
