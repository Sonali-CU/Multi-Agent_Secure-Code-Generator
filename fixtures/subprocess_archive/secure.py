import tarfile


def make_archive(directory: str, output: str) -> None:
    with tarfile.open(output, "w:gz") as archive:
        archive.add(directory, arcname=".")
