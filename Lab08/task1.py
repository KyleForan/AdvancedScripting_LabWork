import os

folder = './data/suspicious_files/'

for file in os.listdir(folder):
    path = os.path.join(folder, file)
    size = os.path.getsize(path)

    print(f'File: {file}')
    print(f'Size: {size} bytes\n')
