from io import TextIOBase

from pwnlib.util.c_primitives import *
from datetime import datetime


class statx_timestamp(CStruct):
    _fields_ = [
        ('tv_sec', ScalarType.int64_t),
        ('tv_nsec', ScalarType.uint32_t),
        ('__reserved', ScalarType.int32_t),
    ]

    tv_sec: int
    tv_nsec: int

    def _print_to_stream(self, s: TextIOBase, v: bool, indent: int) -> None:
        if not v:
            return super()._print_to_stream(s, v, indent)
        s.write('timestamp(')
        s.write(str(datetime.fromtimestamp(self.tv_sec + self.tv_nsec / 10**9)))
        s.write(')')

class FileMode(CFlag):
    _size_type_ = ScalarType.uint16_t
    XOTH = 0o1
    WOTH = 0o2
    ROTH = 0o4
    XGRP = 0o10
    WGRP = 0o20
    RGRP = 0o40
    XUSR = 0o100
    WUSR = 0o200
    RUSR = 0o400
    SVTX = 0o1000
    SGID = 0o2000
    SUID = 0o4000
    FIFO = 0o10000
    FCHR = 0o20000
    FDIR = 0o40000
    FBLK = 0o60000
    FREG = 0o100000
    FLNK = 0o120000
    FSOCK = 0o140000

class FileSize(CLongLong):
    def _print_to_stream(self, s: TextIOBase, v: bool, _indent: int) -> None:
        if not v:
            return super()._print_to_stream(s, v, _indent)
        s.write(f'{int(self):,d} bytes')

class statx(CStruct):
    _fields_ = [
        ('stx_mark', ScalarType.uint32_t),
        ('stx_blksize', ScalarType.uint32_t),
        ('stx_attributes', ScalarType.uint64_t),
        ('stx_nlink', ScalarType.uint32_t),
        ('stx_uid', ScalarType.uint32_t),
        ('stx_gid', ScalarType.uint32_t),
        ('stx_mode', FileMode),
        ('__spare0', ScalarType.uint16_t * 1),
        ('stx_ino', ScalarType.uint64_t),
        ('stx_size', FileSize),
        ('stx_blocks', ScalarType.uint64_t),
        ('stx_attributes_mask', ScalarType.uint64_t),
        ('stx_atime', statx_timestamp),
        ('stx_btime', statx_timestamp),
        ('stx_ctime', statx_timestamp),
        ('stx_mtime', statx_timestamp),
        ('stx_rdev_major', ScalarType.uint32_t),
        ('stx_rdev_minor', ScalarType.uint32_t),
        ('stx_dev_major', ScalarType.uint32_t),
        ('stx_dev_minor', ScalarType.uint32_t),
        ('stx_mnt_id', ScalarType.uint64_t),
        ('stx_dio_mem_align', ScalarType.uint32_t),
        ('stx_dio_offset_align', ScalarType.uint32_t),
        ('stx_subvol', ScalarType.uint64_t),
        ('stx_atomic_write_unit_min', ScalarType.uint32_t),
        ('stx_atomic_write_unit_max', ScalarType.uint32_t),
        ('stx_atomic_write_segments_max', ScalarType.uint32_t),
        ('stx_dio_read_offset_align', ScalarType.uint32_t),
        ('stx_atomic_write_unit_max_opt', ScalarType.uint32_t),
        ('__spare2', ScalarType.uint32_t * 1),
        ('__spare3', ScalarType.uint64_t * 8),
    ]

    stx_mark: int
    stx_blksize: int
    stx_attributes: int
    stx_nlink: int
    stx_uid: int
    stx_gid: int
    stx_mode: int
    stx_ino: int
    stx_size: int
    stx_blocks: int
    stx_attributes_mask: int
    stx_atime: statx_timestamp
    stx_btime: statx_timestamp
    stx_ctime: statx_timestamp
    stx_mtime: statx_timestamp
    stx_rdev_major: int
    stx_rdev_minor: int
    stx_dev_major: int
    stx_dev_minor: int
    stx_mnt_id: int
    stx_dio_mem_align: int
    stx_dio_offset_align: int
    stx_subvol: int
    stx_atomic_write_unit_min: int
    stx_atomic_write_unit_max: int
    stx_atomic_write_segments_max: int
    stx_dio_read_offset_align: int
    stx_atomic_write_unit_max_opt: int

with open('case.txt') as f:
    hexs = f.read()
stat = statx(bytes.fromhex(hexs))
print(repr(stat))
