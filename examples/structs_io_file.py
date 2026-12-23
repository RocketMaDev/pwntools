from pwnlib.util.c_primitives import *
from pwnlib.util.c_primitives.helpers import BytesLike, OSFingerprint
from pwnlib.context import context


class IOFlags(CFlag):
    _size_type_ = ScalarType.int
    _IO_MAGIC = 0xFBAD0000  # Magic number
    _IO_MAGIC_MASK = 0xFFFF0000
    _IO_USER_BUF = 0x0001  # Don't deallocate buffer on close.
    _IO_UNBUFFERED = 0x0002
    _IO_NO_READS = 0x0004  # Reading not allowed.
    _IO_NO_WRITES = 0x0008  # Writing not allowed.
    _IO_EOF_SEEN = 0x0010
    _IO_ERR_SEEN = 0x0020
    _IO_DELETE_DONT_CLOSE = 0x0040  # Don't call close(_fileno) on close.
    _IO_LINKED = 0x0080  # In the list of all open files.
    _IO_IN_BACKUP = 0x0100
    _IO_LINE_BUF = 0x0200
    _IO_TIED_PUT_GET = 0x0400  # Put and get pointer move in unison.
    _IO_CURRENTLY_PUTTING = 0x0800
    _IO_IS_APPENDING = 0x1000
    _IO_IS_FILEBUF = 0x2000
    _IO_USER_LOCK = 0x8000


class IOFlags2(CFlag):
    _size_type_ = ScalarType.int
    _IO_FLAGS2_MMAP = 1
    _IO_FLAGS2_NOTCANCEL = 2
    _IO_FLAGS2_USER_WBUF = 8
    _IO_FLAGS2_NOCLOSE = 32
    _IO_FLAGS2_CLOEXEC = 64
    _IO_FLAGS2_NEED_LOCK = 128


class UnusedBlob(CCharArray):
    _count_ = 1  # anything

    @classmethod
    def _get_count(cls, ctx: OSFingerprint) -> int:
        size = (
            12 * ScalarType.int._get_layout(ctx).size
            - 5 * ScalarType.void_p._get_layout(ctx).size
        )
        if ctx.bits == 32:
            size += 4  # _unused3
        return size


class IO_FILE_plus(CStruct):
    _fields_ = [
        ('_flags', IOFlags),
        ('_IO_read_ptr', ScalarType.void_p),
        ('_IO_read_end', ScalarType.void_p),
        ('_IO_read_base', ScalarType.void_p),
        ('_IO_write_base', ScalarType.void_p),
        ('_IO_write_ptr', ScalarType.void_p),
        ('_IO_write_end', ScalarType.void_p),
        ('_IO_buf_base', ScalarType.void_p),
        ('_IO_buf_end', ScalarType.void_p),
        ('_IO_save_base', ScalarType.void_p),
        ('_IO_backup_base', ScalarType.void_p),
        ('_IO_save_end', ScalarType.void_p),
        ('_markers', ScalarType.void_p),
        ('_chain', ScalarType.void_p),
        ('_fileno', ScalarType.int),
        ('_flags2', IOFlags2 @ 24),
        ('_short_backupbuf', ScalarType.char * 1),
        ('_old_offset', ScalarType.long),
        ('_cur_column', ScalarType.ushort),
        ('_vtable_offset', ScalarType.char),
        ('_shortbuf', ScalarType.char * 1),
        ('_lock', ScalarType.void_p),
        ('_offset', ScalarType.int64_t),
        ('_codecvt', ScalarType.void_p),
        ('_wide_data', ScalarType.void_p),
        ('_freeres_list', ScalarType.void_p),
        ('_freeres_buf', ScalarType.void_p),
        ('_prevchain', ScalarType.void_p),
        ('_mode', ScalarType.int),
        ('_total_written', ScalarType.uint64_t),
        ('_unused2', UnusedBlob),
        ('vtable', ScalarType.void_p),
    ]


hexdump = """
84 2a ad fb 00 00 00 00  00 86 58 55 55 55 00 00
00 86 58 55 55 55 00 00  00 86 58 55 55 55 00 00
00 86 58 55 55 55 00 00  00 86 58 55 55 55 00 00
00 86 58 55 55 55 00 00  00 86 58 55 55 55 00 00
00 8a 58 55 55 55 00 00  00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00  e0 98 e1 f7 ff 7f 00 00
01 00 00 00 00 00 00 00  ff ff ff ff ff ff ff ff
00 00 00 00 00 00 00 00  50 b7 e1 f7 ff 7f 00 00
ff ff ff ff ff ff ff ff  00 00 00 00 00 00 00 00
e0 97 e1 f7 ff 7f 00 00  00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00  08 a5 e1 f7 ff 7f 00 00
ff ff ff ff 00 00 00 00  b4 03 00 00 00 00 00 00
00 00 00 00 00 00 00 00  30 80 e1 f7 ff 7f 00 00
"""
context.arch = 'amd64'
print(len(IO_FILE_plus()))
print(repr(IO_FILE_plus(bytes.fromhex(hexdump))))
