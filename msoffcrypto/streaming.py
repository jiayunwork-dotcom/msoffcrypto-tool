"""Bounded, resumable byte-delivery helpers.

The authenticated Agile decryption path delivers plaintext through these
helpers so that a caller-provided output stream only has to implement
``write(data)`` and may accept only part of each write:

* every ``read()``/``write()`` call transfers at most :data:`MAX_CHUNK_SIZE`
  bytes;
* the integer returned by ``write()`` is honoured -- delivery resumes at the
  first byte not acknowledged by the stream;
* return values outside the documented contract (``0``, ``None``, a negative
  number, a count larger than the chunk, a :class:`bool` or a non-integer)
  raise :class:`OSError`;
* :class:`OSError` raised by the output stream propagates unchanged;
* the output stream is never closed, flushed or repositioned by these
  helpers.
"""

from __future__ import annotations

#: Maximum number of bytes requested from an input stream or handed to a
#: caller-provided ``write()`` in a single call (64 KiB).
MAX_CHUNK_SIZE = 64 * 1024


def write_all(outfile, data, chunk_size=MAX_CHUNK_SIZE):
    """Write every byte of ``data`` to ``outfile``, honouring short writes.

    ``outfile`` only needs a ``write(bytes)`` method.  For each write call
    the stream may return an integer ``n`` with ``1 <= n <= len(chunk)``;
    the next write then carries the unwritten remainder starting at byte
    ``n``.  A return value of ``0``, ``None``, a negative integer, a count
    greater than the chunk length, a boolean or any non-integer raises
    :class:`OSError`.  An :class:`OSError` raised by ``outfile.write`` is
    allowed to propagate as-is.

    The stream is never closed, flushed or seeked.
    """
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    view = memoryview(data)
    total = len(view)
    offset = 0
    while offset < total:
        chunk = view[offset : offset + chunk_size]
        # Pass plain bytes: a write-only sink is only guaranteed to accept
        # the bytes-like objects the IO protocol describes, and this also
        # gives custom sinks a concrete buffer to inspect.
        written = outfile.write(bytes(chunk))

        # ``bool`` is a subclass of ``int`` but True/False are not byte
        # counts, so reject it before the integer check.
        if isinstance(written, bool) or not isinstance(written, int):
            raise OSError(
                "outfile.write() must return an integer number of bytes "
                "written; got {!r}".format(written)
            )
        if written < 1 or written > len(chunk):
            raise OSError(
                "outfile.write() returned an invalid byte count {!r} for a "
                "write of {} bytes".format(written, len(chunk))
            )

        offset += written


def copy_chunked(src, dst, chunk_size=MAX_CHUNK_SIZE):
    """Copy all bytes from readable ``src`` to writable ``dst`` in bounded chunks.

    Each ``src.read()`` requests at most ``chunk_size`` bytes and each
    ``dst.write()`` is driven through :func:`write_all`, so partial writes
    are handled and the per-call sizes stay bounded.
    """
    while True:
        chunk = src.read(chunk_size)
        if not chunk:
            return
        write_all(dst, chunk, chunk_size=chunk_size)
