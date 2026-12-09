apt update
apt install -y python3-venv

cd /mnt/d/GithubRepo/chapering.github.io

python3 -m venv ~/.venvs/discovery-stats

~/.venvs/discovery-stats/bin/python -m pip install -r ./discovery-stats-tools/requirements.txt

~/.venvs/discovery-stats/bin/python ./discovery-stats-tools/scan_discoveries.py \
  /mnt/d/GithubRepo/chapering.github.io/pubs \
  --output ./discovery-results
