# chttpserver

A minimal HTTP/1.1 static file server written in C for learning systems-level programming and network internals.

This project implements a correct, single-process HTTP server using POSIX sockets and filesystem-backed routing. It is designed to emphasize correctness, safety, and clarity over features.

---

## Features

- TCP socket server using POSIX APIs
- HTTP/1.1 request parsing
- Static file serving from a document root
- Safe streaming I/O with partial write handling
- Directory traversal protection
- Proper HTTP status codes (200, 403, 404, 405)
- Graceful connection handling
