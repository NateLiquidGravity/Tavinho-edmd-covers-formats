"""Menu patches for the EverDrive-MD V2 cover firmware.

Helpers are appended after the cover routine at 0x9C00.
The directory list buffer starts at 0xAC2E, so nothing here may grow into 0xA800.
"""

from __future__ import annotations

BASE_ADDR = 0xFF0000
HELPER_OFFSET = 0x9B16
HELPER_LIMIT = 0x9C00
HIDE_FLAG = 0x00FFE31E
SELECT_GAME_CALL = 0x5346
DIR_LIST_CALLS = (0x643A, 0x66C2, 0x67E8)

NAME_CHARS = 36  # columns 2..37, the same span as the selected name at the bottom
INFO_ROW = 23  # the page counter row; the selected entry's size or DIR goes on the right
INFO_COL = 32
BAR_TILE = 0x2001  # the OS solid tile 1 in palette 1
BAR_COLOR = 0x0F00

# Boot palette writes. Font pixels use color index 15.
PALETTE_PATCHES = {
    0x1182: (bytes.fromhex("48780FFF"), bytes.fromhex("487800E0")),  # selected: green
    0x11AC: (bytes.fromhex("48780444"), bytes.fromhex("48780EEE")),  # normal: white
    0x11BE: (bytes.fromhex("2EBC000002AA"), bytes.fromhex("2EBC000000CE")),  # folders: gold
}

LIST_PATCHES = {
    0x6186: (bytes.fromhex("4878001B"), bytes.fromhex("4878") + NAME_CHARS.to_bytes(2, "big")),
    0x6196: (bytes.fromhex("48680004"), bytes.fromhex("48680000")),  # name column d5+0
    # The repaint fills the bottom bar itself, so the bar is blue from the start.
    0x64EA: (bytes.fromhex("48780002"), bytes.fromhex("4878") + BAR_TILE.to_bytes(2, "big")),
    # The hook at 0x65E2 waits for input. Go straight to the button dispatch.
    0x65E8: (bytes.fromhex("66EA"), bytes.fromhex("6030")),
}
INDEX_DRAW_START = 0x613A
INDEX_DRAW_END = 0x6180  # keep addq.w #1,d2 at 0x617A
# The skipped index draw also dropped its stack arguments.
INDEX_DRAW_PATCH = (
    bytes.fromhex("4E71") * ((0x617A - 0x613A) // 2)
    + bytes.fromhex("5242")
    + bytes.fromhex("4E714E71")
)
INFO_DRAW_START = 0x61C4
INFO_DRAW_END = 0x624E

HIDDEN_NAMES = (
    "SYSTEM VOLUME INFORMATION",
    "$RECYCLE.BIN",
    "RECYCLER",
    "EDMD",
)

# The OS loads any file. Select game lists only these ROM types.
GAME_EXTENSIONS = ("BIN", "MD", "SMD", "GEN", "SMS", "32X", "68K", "SGD", "ROM")


class Code:
    def __init__(self, origin: int) -> None:
        self.origin = origin
        self.data = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []
        self.short_fixups: list[tuple[int, str]] = []

    def label(self, name: str) -> None:
        self.labels[name] = self.origin + len(self.data)

    def emit(self, hex_text: str) -> None:
        self.data.extend(bytes.fromhex(hex_text))

    def word(self, value: int) -> None:
        self.data.extend((value & 0xFFFF).to_bytes(2, "big"))

    def long(self, value: int) -> None:
        self.data.extend((value & 0xFFFFFFFF).to_bytes(4, "big"))

    def branch(self, opcode: int, label: str) -> None:
        self.word(opcode)
        self.fixups.append((len(self.data), label))
        self.word(0)

    def short(self, opcode: int, label: str) -> None:
        self.data.append(opcode)
        self.short_fixups.append((len(self.data), label))
        self.data.append(0)

    def pea(self, value: int) -> None:
        self.emit("4878")
        self.word(value)

    def resolve(self) -> bytes:
        for pos, label in self.fixups:
            disp = self.labels[label] - (self.origin + pos)
            if not -0x8000 <= disp <= 0x7FFF:
                raise ValueError(f"branch to {label} out of range")
            self.data[pos : pos + 2] = (disp & 0xFFFF).to_bytes(2, "big")
        for pos, label in self.short_fixups:
            disp = self.labels[label] - (self.origin + pos + 1)
            if not -0x80 <= disp <= 0x7F or disp == 0:
                raise ValueError(f"short branch to {label} out of range")
            self.data[pos] = disp & 0xFF
        return bytes(self.data)


def _jsr(c: Code, addr: int) -> None:
    c.emit("4EB9")
    c.long(addr)


def _fold(text: bytes) -> bytes:
    return bytes(b | 0x20 for b in text)


def build_helpers(origin_off: int = HELPER_OFFSET) -> tuple[bytes, dict[str, int]]:
    c = Code(BASE_ADDR + origin_off)

    c.label("select_game_browser")
    c.emit("13FC0001")
    c.long(HIDE_FLAG)
    # The browser reads its path and mode at fixed stack offsets.
    # Copy both arguments so this extra jsr does not hide them.
    c.emit("2F2F0008")
    c.emit("2F2F0008")
    _jsr(c, BASE_ADDR + 0x6322)
    c.emit("508F")  # drop the copied arguments, keep the caller's
    c.emit("4239")
    c.long(HIDE_FLAG)
    c.emit("4E75")

    c.label("dir_list_filtered")
    # Palette 1 index 1 colors the bottom bar. Every browser lists a folder
    # before its first repaint, so the color is ready in time.
    c.emit("23FCC022000000C00004")
    c.emit("33FC")
    c.word(BAR_COLOR)
    c.long(0xC00000)
    # 0x259C reads the directory path from 8(a7) after saving d2.
    # Forward the caller's path; the extra jsr would otherwise pass a return address.
    c.emit("2F2F0004")
    _jsr(c, BASE_ADDR + 0x259C)
    c.emit("588F")
    c.emit("4A00")
    c.branch(0x6600, "dir_done")
    c.emit("4A39")
    c.long(HIDE_FLAG)
    c.branch(0x6700, "dir_done")
    c.emit("48E70338")  # d6-d7/a2-a4
    c.emit("287900FFCC7C")  # a4 = directory list
    c.emit("3E14")  # d7 = entry count
    c.emit("5347")
    c.branch(0x6500, "dir_restore")  # empty folder

    # Records are stored in disk order. Walking them in that order reads each
    # directory sector about once through the OS one-sector cache.
    c.emit("45EC0012")  # a2 = first record
    c.label("dir_scan")
    c.emit("4A6A000A")
    c.short(0x66, "dir_folder")

    # Files: only the extension in the 8.3 entry is needed.
    c.emit("2F12")
    _jsr(c, BASE_ADDR + 0x1F5E)
    c.emit("588F")
    c.emit("4A00")
    c.branch(0x6600, "dir_next")
    c.emit("302A0008")
    c.emit("EB48")  # lsl.w #5,d0
    c.emit("207900FFCC74")
    c.emit("D0C0")  # adda.w d0,a0
    c.emit("22280008")  # d1 = extension and attribute
    c.emit("008120202020")
    c.emit("4201")
    c.branch(0x43FA, "game_extensions")
    c.label("dir_ext_loop")
    c.emit("2019")
    c.short(0x67, "dir_hide")
    c.emit("B280")
    c.short(0x66, "dir_ext_loop")
    c.short(0x60, "dir_next")

    # Folders: the record already holds the first four characters. Read the
    # full name only when those match a hidden folder.
    c.label("dir_folder")
    c.emit("222A0004")
    c.branch(0x47FA, "hidden_names")
    c.label("dir_name_loop")
    c.emit("201B")
    c.short(0x67, "dir_next")
    c.emit("B280")
    c.short(0x67, "dir_name_check")
    c.label("dir_name_skip")
    c.emit("4A1B")
    c.short(0x66, "dir_name_skip")
    c.emit("200B")
    c.emit("5280")
    c.emit("08800000")  # bclr #0,d0: next entry is word aligned
    c.emit("2640")
    c.short(0x60, "dir_name_loop")

    c.label("dir_name_check")
    c.emit("4FEFFEF0")
    c.emit("2F0F")
    c.emit("2F0A")
    _jsr(c, BASE_ADDR + 0x3188)
    c.emit("508F")
    c.emit("4A00")
    c.short(0x66, "dir_name_keep")
    c.emit("41EF000E")
    c.label("dir_name_cmp")
    c.emit("1018")
    c.emit("121B")
    c.short(0x67, "dir_name_end")
    c.emit("00000020")
    c.emit("B001")
    c.short(0x67, "dir_name_cmp")
    c.label("dir_name_keep")
    c.emit("4FEF0110")
    c.short(0x60, "dir_next")
    c.label("dir_name_end")
    c.emit("4FEF0110")
    c.emit("4A00")
    c.short(0x66, "dir_next")

    c.label("dir_hide")
    c.emit("50EA000A")  # mark the unused high byte of the folder flag
    c.label("dir_next")
    c.emit("45EA000C")
    c.branch(0x51CF, "dir_scan")

    # The list is sorted through the pointer table, so only pointers move.
    c.emit("41EC1812")
    c.emit("2248")
    c.emit("3E14")
    c.emit("5347")
    c.emit("7C00")
    c.label("dir_compact")
    c.emit("2458")
    c.emit("4A2A000A")
    c.short(0x66, "dir_compact_next")
    c.emit("22CA")
    c.emit("5246")
    c.label("dir_compact_next")
    c.branch(0x51CF, "dir_compact")
    c.emit("3886")

    c.label("dir_restore")
    c.emit("4CDF1CC0")
    c.emit("7000")
    c.label("dir_done")
    c.emit("4E75")

    c.label("game_extensions")
    for ext in GAME_EXTENSIONS:
        c.data.extend(_fold(ext.ljust(3).encode("ascii")) + b"\0")
    c.long(0)

    c.label("hidden_names")
    prefixes = set()
    for name in HIDDEN_NAMES:
        folded = _fold(name.encode("ascii"))
        if len(folded) < 4 or folded[:4] in prefixes:
            raise ValueError(f"{name} needs a distinct four-character prefix")
        prefixes.add(folded[:4])
        c.data.extend(folded[:4] + folded + b"\0")
        if len(c.data) & 1:
            c.data.append(0)
    c.long(0)

    return c.resolve(), c.labels


def build_info_draw() -> bytes:
    """Replace the per-row DIR/size column with one field for the selected entry."""
    c = Code(BASE_ADDR + INFO_DRAW_START)
    c.labels["next_row"] = BASE_ADDR + INFO_DRAW_END
    c.emit("4A44")  # d4 is 0 only on the selected row
    c.branch(0x6600, "next_row")
    # Clear the old field.
    c.pea(1)
    c.pea(40 - INFO_COL)
    c.pea(INFO_ROW)
    c.pea(INFO_COL)
    c.emit("42A7")
    c.emit("2F3C0000C000")
    _jsr(c, BASE_ADDR + 0x8ED0)
    c.emit("4FEF0018")

    c.pea(INFO_ROW)
    c.pea(INFO_COL)
    c.emit("42A7")
    c.emit("7000")
    c.emit("1003")
    c.emit("E548")
    c.emit("20730000")  # a0 = record
    c.emit("4A68000A")
    c.short(0x67, "info_file")
    c.emit("487900FF9799")  # "DIR"
    c.emit("2F3C0000C000")
    _jsr(c, BASE_ADDR + 0x90A4)
    c.short(0x60, "info_done")
    c.label("info_file")
    c.emit("7000")
    c.emit("1003")
    c.emit("C0FC0110")
    c.emit("41F900FFCCB2")
    c.emit("20300804")  # file size
    c.emit("720A")
    c.emit("E2A8")  # in KB
    c.emit("2F00")
    c.emit("487900FF951F")
    _jsr(c, BASE_ADDR + 0x7CA4)
    c.label("info_done")
    c.emit("4FEF0014")
    c.short(0x60, "next_row")
    code = c.resolve()
    room = INFO_DRAW_END - INFO_DRAW_START
    if len(code) > room:
        raise ValueError("info field code does not fit")
    return code + bytes.fromhex("4E71") * ((room - len(code)) // 2)


def _expect(data: bytearray, off: int, old: bytes) -> None:
    found = bytes(data[off : off + len(old)])
    if found != old:
        raise SystemExit(f"bytes antigos em 0x{off:04X} nao conferem: {found.hex()} != {old.hex()}")


def apply_menu_patches(data: bytearray, helpers: bytes, labels: dict[str, int]) -> dict[str, int]:

    for off, (old, new) in {**PALETTE_PATCHES, **LIST_PATCHES}.items():
        if bytes(data[off : off + len(new)]) == new:
            continue
        _expect(data, off, old)
        data[off : off + len(new)] = new

    current = bytes(data[INDEX_DRAW_START:INDEX_DRAW_END])
    if current != INDEX_DRAW_PATCH:
        if current[:4] != bytes.fromhex("48780003"):
            raise SystemExit("desenho do indice nao confere")
        data[INDEX_DRAW_START:INDEX_DRAW_END] = INDEX_DRAW_PATCH

    info = build_info_draw()
    if bytes(data[INFO_DRAW_START:INFO_DRAW_END]) != info:
        _expect(data, INFO_DRAW_START, bytes.fromhex("2003E5880280000003FC"))
        _expect(data, INFO_DRAW_END - 4, bytes.fromhex("4FEF0014"))
        data[INFO_DRAW_START:INFO_DRAW_END] = info

    select_new = bytes.fromhex("4EB9") + labels["select_game_browser"].to_bytes(4, "big")
    if bytes(data[SELECT_GAME_CALL : SELECT_GAME_CALL + 6]) != select_new:
        _expect(data, SELECT_GAME_CALL, bytes.fromhex("4EB900FF6322"))
        data[SELECT_GAME_CALL : SELECT_GAME_CALL + 6] = select_new

    dir_new = bytes.fromhex("4EB9") + labels["dir_list_filtered"].to_bytes(4, "big")
    for off in DIR_LIST_CALLS:
        if bytes(data[off : off + 6]) == dir_new:
            continue
        _expect(data, off, bytes.fromhex("4EB900FF259C"))
        data[off : off + 6] = dir_new

    start = labels["select_game_browser"] - BASE_ADDR
    data[start : start + len(helpers)] = helpers
    return labels
