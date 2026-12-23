import socket, sys
for p in (4, 47, 50, 132, 253):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, p) as s:
            s.sendto(b"\0\0\x08\0" + b"x" * 60, (sys.argv[1], 0)); print(p, "sent")
    except OSError as e: print(p, e)
