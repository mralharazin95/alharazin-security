import subprocess
import sys


def rotate_logs():
    subprocess.run("logrotate /etc/logrotate.d/shop", shell=True, check=False)


def archive(path):
    subprocess.run(f"tar czf /tmp/archive.tgz {path}", shell=True, check=False)


if __name__ == "__main__":
    archive(sys.argv[1])
