import os


def make_archive(directory: str, output: str) -> None:
    os.system("tar -czf " + output + " " + directory)
