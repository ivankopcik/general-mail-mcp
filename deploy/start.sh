#!/bin/sh
# Štart produkčného kontajnera: stiahne aktuálny kód z gitu (git pull vetvy GIT_BRANCH, predvolene main),
# pri zmene package-lock.json nainštaluje závislosti a spustí server.
# Nasadenie novej verzie = push do main a reštart kontajnera.
#
# Premenné: GIT_BRANCH (predvolene main), GIT_COMMIT (voliteľné: pripne konkrétny commit, napr. pri návrate
# na staršiu verziu). Repozitár je naklonovaný v /home/node/app (klonuje ho príkaz v docker-compose.yml).
#
# Celé telo je vo funkcii: shell ju načíta celú vopred, takže mu neprekáža, že git pull prepíše aj tento súbor.

main() {
  set -eu
  cd /home/node/app
  branch="${GIT_BRANCH:-main}"

  # git pull bez rizika konfliktov: lokálne zmeny sa zahodia, node_modules (ignorované gitom) ostanú
  if git fetch --quiet origin "$branch"; then
    git checkout --quiet --force -B "$branch" "origin/$branch"
  else
    echo "[deploy] git fetch zlyhal, spúšťam naposledy stiahnutý kód" >&2
  fi
  if [ -n "${GIT_COMMIT:-}" ]; then
    git checkout --quiet --force "$GIT_COMMIT"
  fi
  echo "[deploy] kód: $(git log -1 --format='%h %ad %s' --date=format:'%Y-%m-%d %H:%M')"

  # závislosti len pri zmene lockfile
  lock="$(sha256sum package-lock.json | cut -d' ' -f1)"
  if [ ! -d node_modules ] || [ "$(cat node_modules/.lock-sha256 2>/dev/null || true)" != "$lock" ]; then
    echo "[deploy] inštalujem závislosti (npm ci)"
    NPM_CONFIG_UPDATE_NOTIFIER=false npm ci --omit=dev --no-audit --no-fund
    echo "$lock" > node_modules/.lock-sha256
  fi

  exec node src/server.js
}

main "$@"
