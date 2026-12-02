#!/bin/sh
# 安装面板。旁边有编好的程序就直接装；没有就从 GitHub Release 下载。
# 用法: PANEL_ADMIN_PASSWORD='至少8位' sh install-panel.sh
set -eu

# 发布前把 OWNER 改成你的 GitHub 用户名，仓库名保持一致即可。
REPO="${RELAY_REPO:-feimiaoyun/Miaopanel}"

if [ "$(id -u)" -ne 0 ]; then
  echo "请用 root 运行" >&2
  exit 1
fi
if [ -z "${PANEL_ADMIN_PASSWORD:-}" ] || [ "${#PANEL_ADMIN_PASSWORD}" -lt 8 ]; then
  echo "用法: PANEL_ADMIN_PASSWORD='至少8位' sh install-panel.sh" >&2
  exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ;;
  *) echo "目前只提供 Linux amd64，这台是 $ARCH" >&2; exit 1 ;;
esac

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT

if [ -x ./relaypanel ] && [ -x ./relayd ]; then
  cp ./relaypanel ./relayd "$WORKDIR/"
else
  case "$REPO" in
    OWNER/*|*OWNER*)
      echo "请先把脚本里的 REPO 改成你的仓库，例如 feimiaoyun/Miaopanel" >&2
      echo "或运行时指定: RELAY_REPO=用户名/relay-panel PANEL_ADMIN_PASSWORD='...' sh install-panel.sh" >&2
      exit 1
      ;;
  esac
  URL="https://github.com/${REPO}/releases/latest/download/relay-panel-linux-amd64.tar.gz"
  echo "下载 $URL"
  curl -fL --retry 3 -o "$WORKDIR/pkg.tar.gz" "$URL"
  tar -C "$WORKDIR" -xzf "$WORKDIR/pkg.tar.gz"
fi

if [ ! -x "$WORKDIR/relaypanel" ] || [ ! -x "$WORKDIR/relayd" ]; then
  echo "安装包里没有 relaypanel 或 relayd" >&2
  exit 1
fi

install -d /usr/local/bin /var/lib/relaypanel /etc/relaypanel
install -m 755 "$WORKDIR/relaypanel" /usr/local/bin/relaypanel
install -m 755 "$WORKDIR/relayd" /usr/local/bin/relayd
pass=$(printf '%s' "$PANEL_ADMIN_PASSWORD" | sed 's/\\/\\\\/g; s/"/\\"/g')
umask 077
printf 'PANEL_ADMIN_PASSWORD="%s"\n' "$pass" > /etc/relaypanel/panel.env
chmod 600 /etc/relaypanel/panel.env
cat > /etc/systemd/system/relaypanel.service << 'UNIT'
[Unit]
Description=Miao面板
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/relaypanel/panel.env
ExecStart=/usr/local/bin/relaypanel -listen 0.0.0.0:8080 -data /var/lib/relaypanel -agent /usr/local/bin/relayd
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now relaypanel
echo
echo "面板已启动: http://这台机器的IP:8080"
echo "账号 admin    口令是刚才设置的那个"
echo "安全组放行 TCP 8080。装好后在面板里添加节点，安装命令会显示在节点页。"
