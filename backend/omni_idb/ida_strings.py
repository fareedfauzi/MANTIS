"""Strings of an open IDA database. Runs inside IDA."""
from __future__ import annotations


def whole_string(item) -> tuple[int, str]:
    """Address and text of an entry of idautils.Strings().

    IDA often turns the first character of a UTF-16 string into a word of its own, because the code points at it, and starts the
    string one character later. The reference to that word is what tells it apart from unrelated bytes."""
    import ida_bytes
    import ida_idaapi
    import ida_nalt
    import ida_xref

    ea, text = int(item.ea), str(item)
    kind = getattr(item, "strtype", ida_nalt.STRTYPE_C)
    if text and ida_nalt.get_strtype_bpu(kind) == 2:
        first = ida_bytes.get_word(ea - 2)
        if 0x20 <= first < 0x7F and ida_xref.get_first_dref_to(ea - 2) != ida_idaapi.BADADDR:
            return ea - 2, chr(first) + text
    return ea, text
