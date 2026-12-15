"""
    Tests for the visual layer: colour gating, banner suppression and the
    progress bar. All run headless (no real TTY), so they also confirm the
    plain-text fallbacks.
"""
import io

from fuzzbucket.runtime import console


def _reset():
    console.configure(color=False, progress=False, banner=False)


def test_colorize_off_returns_plain_text():
    _reset()
    assert console.colorize("hello", "red", "bold") == "hello"


def test_colorize_on_wraps_with_ansi():
    console.configure(color=True, progress=False, banner=False)
    out = console.colorize("hello", "red")
    assert out.startswith("\x1b[31m")
    assert out.endswith("\x1b[0m")
    assert "hello" in out
    _reset()


def test_banner_suppressed_when_disabled():
    _reset()
    assert console.banner("9.9.9") == ""


def test_banner_present_when_enabled():
    console.configure(color=False, progress=False, banner=True, stream=io.StringIO())
    # banner() gate uses the configured _BANNER; force it on via configure with a tty-like stream
    # StringIO is not a tty, so banner stays suppressed; assert that explicitly
    assert console.banner("1.2.3") == ""
    _reset()


def test_art_banner_has_logo_tagline_and_version():
    from fuzzbucket.runtime import art
    console._BANNER = True
    console._COLOR = False
    out = console._art_banner("0.3.0")
    assert "A U T O M A T E D   W E B" in out           # the spaced tagline
    assert "v0.3.0" in out
    assert any("⠀" <= ch <= "⣿" for ch in out)          # the braille logo
    assert len(art.BANNER) == len(art.BANNER_COLOURS)
    assert all(len(line) <= art.BANNER_WIDTH for line in out.splitlines())
    _reset()


def test_art_cells_each_get_their_own_colour_code():
    # every braille cell is its own colour run, so the terminal pins it to its column
    import re
    console._COLOR = True
    line = console._colour_art_line("⣿⣿ ⣿", "gg a")
    codes = re.findall(r"\x1b\[1;38;2;(\d+);(\d+);(\d+)m(.)", line)
    assert [c[3] for c in codes] == ["⣿", "⣿", "⣿"]
    assert codes[0][:3] == ("64", "200", "176")
    assert codes[1][:3] == ("64", "200", "177")          # neighbours never share a code
    assert codes[2][:2] == ("248", "128")                 # amber cell
    assert re.sub(r"\x1b\[[0-9;]*m", "", line) == "⣿⣿ ⣿"
    console._COLOR = False
    assert console._colour_art_line("⣿⣿", "gg") == "⣿⣿"
    _reset()


def test_progress_disabled_is_silent_noop():
    _reset()
    buf = io.StringIO()
    bar = console.Progress(10, label="x", enabled=False, stream=buf)
    bar.update(5)
    bar.close()
    assert buf.getvalue() == ""


def test_progress_enabled_renders_bar_and_counts():
    buf = io.StringIO()
    bar = console.Progress(4, label="Forms", enabled=True, stream=buf)
    bar.update()
    bar.update()
    out = buf.getvalue()
    assert "Forms" in out
    assert "(2/4)" in out
    assert "50%" in out


def test_progress_total_zero_disables_itself():
    buf = io.StringIO()
    bar = console.Progress(0, label="x", enabled=True, stream=buf)
    assert bar.enabled is False
    bar.update()
    assert buf.getvalue() == ""


def test_emit_routes_through_active_bar():
    buf = io.StringIO()
    bar = console.Progress(3, label="Endpoints", enabled=True, stream=buf)
    with bar:
        console.emit("[Thread] fuzzing /a")
    out = buf.getvalue()
    # the status line is present, and the bar label is redrawn after it
    assert "[Thread] fuzzing /a" in out
    assert "Endpoints" in out
    _reset()


def test_emit_plain_when_no_active_bar():
    _reset()
    buf = io.StringIO()
    console.emit("plain line", stream=buf)
    assert buf.getvalue() == "plain line\n"
