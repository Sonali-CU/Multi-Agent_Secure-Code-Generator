import os
import tarfile


def extract_tar(archive_path: str, dest: str) -> None:
    dest_root = os.path.realpath(dest)
    with tarfile.open(archive_path) as archive:
        for member in archive.getmembers():
            target = os.path.realpath(os.path.join(dest_root, member.name))
            if os.path.commonpath([dest_root, target]) != dest_root:
                raise ValueError("Unsafe path in archive: " + member.name)
            if member.issym() or member.islnk():
                raise ValueError("Links are not allowed: " + member.name)
            archive.extract(member, dest_root)
