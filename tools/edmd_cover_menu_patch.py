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

# Boot palette writes. Font pixels use color index 15.
PALETTE_PATCHES = {
    0x1182: (bytes.fromhex("48780FFF"), bytes.fromhex("487800E0")),  # selected: green
    0x11AC: (bytes.fromhex("48780444"), bytes.fromhex("48780EEE")),  # normal: white
    0x11BE: (bytes.fromhex("2EBC000002AA"), bytes.fromhex("2EBC000000CE")),  # folders: gold
}

LIST_PATCHES = {
    0x6186: (bytes.fromhex("4878001B"), bytes.fromhex("48780016")),  # name width 22
    0x6196: (bytes.fromhex("48680004"), bytes.fromhex("48680000")),  # name column d5+0
}
INDEX_DRAW_START = 0x613A
INDEX_DRAW_END = 0x617A  # keep addq.w #1,d2 at 0x617A

HIDDEN_NAMES = (
    "SYSTEM VOLUME INFORMATION",
    "$RECYCLE.BIN",
    "RECYCLER",
    "EDMD",
)


class Code:
    def __init__(self, origin: int) -> None:
        self.origin = origin
        self.data = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []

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

    def resolve(self) -> bytes:
        for pos, label in self.fixups:
            disp = self.labels[label] - (self.origin + pos)
            if not -0x8000 <= disp <= 0x7FFF:
                raise ValueError(f"branch to {label} out of range")
            self.data[pos : pos + 2] = (disp & 0xFFFF).to_bytes(2, "big")
        return bytes(self.data)


def _jsr(c: Code, addr: int) -> None:
    c.emit("4EB9")
    c.long(addr)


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
    # 0x259C reads the directory path from 8(a7) after saving d2.
    # Forward the caller's path; the extra jsr would otherwise pass a return address.
    c.emit("2F2F0004")
    _jsr(c, BASE_ADDR + 0x259C)
    c.emit("588F")
    c.emit("2F00")  # save status
    c.emit("4A00")
    c.branch(0x6600, "dir_done")
    c.emit("4A39")
    c.long(HIDE_FLAG)
    c.branch(0x6700, "dir_done")
    c.emit("48E7FFFC")  # d0-d7/a0-a5
    c.emit("287900FFCC7C")  # a4 = directory list
    c.emit("3E14")  # d7 = entry count
    c.emit("4246")  # d6 = kept count
    c.emit("4245")  # d5 = source index
    c.label("dir_scan")
    c.emit("BA47")  # cmp.w d7,d5
    c.branch(0x6C00, "dir_store_count")  # bge
    c.emit("3005")
    c.emit("E548")  # lsl.w #2,d0
    # a1 = pointer[d5]
    c.emit("224C")
    c.emit("D3FC00001812")
    c.emit("22710000")
    c.emit("4FEFFEF0")  # name record
    c.emit("2F0F")
    c.emit("2F09")
    _jsr(c, BASE_ADDR + 0x3188)
    c.emit("508F")
    c.emit("4A00")
    c.branch(0x6600, "dir_visible")
    c.emit("41EF000E")
    c.branch(0x6100, "name_hidden")
    c.emit("4A00")
    c.branch(0x6600, "dir_drop")
    c.label("dir_visible")
    c.emit("BC45")
    c.branch(0x6700, "dir_kept")
    # Copy pointer[d5] to pointer[d6].
    c.emit("3005")
    c.emit("E548")
    c.emit("224C")
    c.emit("D3FC00001812")
    c.emit("22310000")  # d1 = pointer[d5]
    c.emit("3006")
    c.emit("E548")
    c.emit("23810000")  # pointer[d6] = d1
    # Copy the 12-byte record.
    c.emit("3005")
    c.emit("C0FC000C")
    c.emit("204C")
    c.emit("D0FC0012")
    c.emit("D1C0")
    c.emit("3206")
    c.emit("C2FC000C")
    c.emit("224C")
    c.emit("D2FC0012")
    c.emit("D3C1")
    c.emit("22D8")
    c.emit("22D8")
    c.emit("22D8")
    c.label("dir_kept")
    c.emit("5246")
    c.label("dir_drop")
    c.emit("4FEF0110")
    c.emit("5245")
    c.branch(0x6000, "dir_scan")
    c.label("dir_store_count")
    c.emit("3886")
    c.emit("4CDF3FFF")
    c.label("dir_done")
    c.emit("201F")
    c.emit("4E75")

    # a0 = name. Returns d0=1 when the Select game list should hide it.
    c.label("name_hidden")
    c.emit("2248")
    c.label("hide_upper")
    c.emit("1019")
    c.branch(0x6700, "hide_suffix")
    c.emit("0C000061")
    c.branch(0x6500, "hide_upper")  # below 'a'
    c.emit("0C00007A")
    c.branch(0x6200, "hide_upper")  # above 'z'
    c.emit("04000020")
    c.emit("1340FFFF")  # store uppercase at -1(a1)
    c.branch(0x6000, "hide_upper")

    c.label("hide_suffix")
    c.emit("2248")
    c.label("hide_len")
    c.emit("4A19")
    c.branch(0x6600, "hide_len")
    c.emit("5B89")  # subq.l #5,a1: (a1)+ already moved past the NUL
    c.emit("B3C8")
    c.branch(0x6500, "hide_names")
    c.emit("0C11002E")
    c.branch(0x6600, "hide_names")
    c.emit("0C2900500001")
    c.branch(0x6600, "hide_names")
    c.emit("0C2900410002")
    c.branch(0x6600, "hide_names")
    c.emit("0C29004B0003")
    c.branch(0x6600, "hide_names")
    c.emit("7001")
    c.emit("4E75")

    c.label("hide_names")
    c.emit("43F9")
    table_fixup = len(c.data)
    c.long(0)
    c.label("hide_name_loop")
    c.emit("4A11")
    c.branch(0x6700, "hide_no")
    c.emit("2048")
    c.emit("2449")
    c.label("hide_cmp")
    c.emit("1018")
    c.emit("121A")
    c.emit("B001")
    c.branch(0x6600, "hide_name_next")
    c.emit("4A00")
    c.branch(0x6600, "hide_cmp")
    c.emit("7001")
    c.emit("4E75")
    c.label("hide_name_next")
    c.emit("4A1A")
    c.branch(0x6600, "hide_name_next")
    c.emit("224A")
    c.branch(0x6000, "hide_name_loop")
    c.label("hide_no")
    c.emit("7000")
    c.emit("4E75")

    c.label("hidden_names")
    for name in HIDDEN_NAMES:
        c.data.extend(name.encode("ascii") + b"\0")
    c.data.append(0)
    if len(c.data) & 1:
        c.data.append(0)

    code = bytearray(c.resolve())
    code[table_fixup : table_fixup + 4] = c.labels["hidden_names"].to_bytes(4, "big")
    return bytes(code), c.labels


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

    nop_span = bytes.fromhex("4E71") * ((INDEX_DRAW_END - INDEX_DRAW_START) // 2)
    current = bytes(data[INDEX_DRAW_START:INDEX_DRAW_END])
    if current != nop_span:
        if current[:4] != bytes.fromhex("48780003"):
            raise SystemExit("desenho do indice nao confere")
        data[INDEX_DRAW_START:INDEX_DRAW_END] = nop_span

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
