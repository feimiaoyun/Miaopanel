# Miao面板

Miaopanel是免费的个人转发面板。规则在面板上改，转发在每台入口机器上跑。面板关掉，已经在转的连接不会断。

支持 TCP 和 UDP 同时转发。Linux 上使用 splice 零拷贝，管道大小可按机器单独设置。同一端口可以按 SNI 分流，只识别域名，不解密流量。

项目地址：[https://github.com/feimiaoyun/Miaopanel](https://github.com/feimiaoyun/Miaopanel)

目前面板和中转机都只提供 Linux amd64。

## 安装面板

在准备当面板的机器上推荐debian13 逐条执行：

```bash
apt update -y  && apt install -y curl

curl -fL -o Miaopanel-amd64.tar.gz https://github.com/feimiaoyun/Miaopanel/releases/latest/download/Miaopanel-amd64.tar.gz

tar -xzf Miaopanel-amd64.tar.gz

PANEL_ADMIN_PASSWORD='wopfada123' sh install-panel.sh
```

口令只在第一次建立数据库时生效。装好后打开 `http://服务器IP:8080`，账号是 `admin`。


## 不把 8080 暴露到公网

编辑 `/etc/systemd/system/relaypanel.service`，把 `-listen 0.0.0.0:8080` 改成 `-listen 127.0.0.1:8080`，然后：

执行
```bash
systemctl daemon-reload
systemctl restart relaypanel
```

用 Nginx 反代到域名,教程为简易化自签证书+cloudflare cdn
```
DOMAIN=zfmb.yunjiu.one

apt-get update && apt-get install -y nginx openssl

mkdir -p /etc/nginx/ssl

openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
  -keyout /etc/nginx/ssl/panel.key \
  -out /etc/nginx/ssl/panel.crt \
  -subj "/CN=$DOMAIN"

cat > /etc/nginx/sites-available/relaypanel <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    return 301 https://\$host\$request_uri;
}
server {
    listen 443 ssl;
    server_name $DOMAIN;
    ssl_certificate     /etc/nginx/ssl/panel.crt;
    ssl_certificate_key /etc/nginx/ssl/panel.key;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }
}
EOF

ln -sf /etc/nginx/sites-available/relaypanel /etc/nginx/sites-enabled/relaypanel

nginx -t && systemctl reload nginx
```

## 添加中转机

1. 在面板里先添加入口组，再添加节点。
2. 打开这台节点，复制里面的安装命令。
3. 到中转机上执行。脚本会问一次管道大小，单位是 KB，直接回车就是 256。常用 128 或 256，最大 4096(并非越大越好）。
4. 令牌只用一次，大约 30 分钟内有效。成功后，密钥留在 `/var/lib/relayd/node.json`。

## 添加转发

同一入口组里的每台机器听同一套规则。添加规则时选择入口组、监听端口和出口。协议默认 TCP 和 UDP 一起转发。

同一个端口要按域名分到不同出口时，打开规则里的 SNI。填写要匹配的域名。没匹配到的连接走该端口的默认目标。





## 安装方法二 从源码编译

需要 Go 1.23。

```bash
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o relaypanel ./cmd/panel
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o relayd ./cmd/relayd
PANEL_ADMIN_PASSWORD='至少8位' sh install-panel.sh
```

目录里已经有这两个程序时，安装脚本不会再去 GitHub 下载。
