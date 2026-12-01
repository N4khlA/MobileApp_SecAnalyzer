"""resources.arsc: the compiled resource table of an APK. Its global string
pool holds every string value of the app's resources (strings.xml entries,
string arrays, file paths), which a compiled app no longer ships as text."""

import struct
from typing import List, Optional

from . import axml

RES_TABLE = 0x0002
RES_STRING_POOL = 0x0001


def value_strings(data: bytes) -> Optional[List[str]]:
    """The global string pool, or None when data is not a resource table."""
    try:
        ctype, hsize, size = struct.unpack_from("<HHI", data, 0)
        if ctype != RES_TABLE or size > len(data):
            return None
        ptype, _phsize, psize = struct.unpack_from("<HHI", data, hsize)
        if ptype != RES_STRING_POOL or hsize + psize > len(data):
            return None
        return axml._read_string_pool(data, hsize, psize)
    except (struct.error, IndexError, UnicodeDecodeError, ValueError):
        return None
