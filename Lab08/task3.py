with open('./data/logs/process_log.txt') as file:
    for line in file.read().splitlines():
        print(line)
