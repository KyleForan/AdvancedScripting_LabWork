# plugins/parser.py


def parse_log(line: str):
    parts = line.strip().split()

    if len(parts) < 2:
        return None

    try:
        return {"ip": parts[0], "status_code": parts[-2]}
    except:
        return None


if __name__ == "__main__":
    lines = [
        '10.0.0.1 - - [time] "GET / HTTP/1.1" 403 200',
        '192.168.1.26 - - [15/Jul/2009:14:58:59 -0700] "POST / HTTP/1.1" 500 200',
        '192.168.1.26 - - [time] "POST / HTTP/1.1" 500 200',
        "21345678",
    ]

    for line in lines:
        result = parse_log(line)
        if result:
            print(result)
