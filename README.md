# Miao面板

Miaopanel 1.0 是免费的个人转发面板。规则在面板上改，转发在每台入口机器上跑。面板关掉，已经在转的连接不会断。

支持 TCP 和 UDP 同时转发。Linux 上使用 splice 零拷贝，管道大小可按机器单独设置。同一端口可以按 SNI 分流，只识别域名，不解密流量。

项目地址：[https://github.com/feimiaoyun/Miaopanel](https://github.com/feimiaoyun/Miaopanel)

目前面板和中转机都只提供 Linux amd64。

## 安装面板

在准备当面板的机器上，用 root 执行：

```bash
curl -fsSL https://raw.githubusercontent.com/feimiaoyun/Miaopanel/main/install-panel.sh | PANEL_ADMIN_PASSWORD='至少8位' bash
```

口令只在第一次建立数据库时生效。装好后打开 `http://服务器IP:8080`，账号是 `admin`。

安全组放行 TCP 8080。面板和中转机的时间差不能超过 60 秒，否则节点注册会被拒绝。

```bash
timedatectl set-ntp true
```

## 添加中转机

1. 在面板里先添加入口组，再添加节点。
2. 打开这台节点，复制里面的安装命令。
3. 到中转机上用 root 执行。脚本会再问一次管道大小，单位是 KB，直接回车就是 256。常用 128 或 256，最大 4096。
4. 令牌只用一次，大约 30 分钟内有效。注册成功后，密钥留在 `/var/lib/relayd/node.json`。

这台机器如果已经装过被控，脚本会问：

```text
检测到已安装的被控。输入 y 删除后安装，输入 n 退出:
```

输入 `y` 会删掉旧节点再装。输入 `n` 什么都不改。换面板地址时不要选 `y`，只改 `/etc/relayd/relayd.env` 里的 `RELAYD_PANEL`，然后执行 `systemctl restart relayd`。

## 添加转发

同一入口组里的每台机器听同一套规则。添加规则时选择入口组、监听端口和出口。协议默认 TCP 和 UDP 一起转发。

同一个端口要按域名分到不同出口时，打开规则里的 SNI。填写要匹配的域名。没匹配到的连接走该端口的默认目标。

## 不把 8080 暴露到公网

编辑 `/etc/systemd/system/relaypanel.service`，把 `-listen 0.0.0.0:8080` 改成 `-listen 127.0.0.1:8080`，然后：

```bash
systemctl daemon-reload
systemctl restart relaypanel
```

用 Nginx 反代到域名。被控的连接是 WebSocket `/agent/v1`，要转发 `Upgrade`，超时放长。

```nginx
server {
    listen 443 ssl;
    server_name panel.example.com;
    ssl_certificate     /path/fullchain.pem;
    ssl_certificate_key /path/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

中转机安装命令里的面板地址要写成这个域名，不能再写 `127.0.0.1`。

## 账号

管理员可以改站点名称和账号。操作员可以改规则、节点和流量，不能管账号。停用某个账号或修改它的口令后，那个账号会立刻退出。

## 从源码编译

需要 Go 1.23。

```bash
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o relaypanel ./cmd/panel
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o relayd ./cmd/relayd
PANEL_ADMIN_PASSWORD='至少8位' sh install-panel.sh
```

目录里已经有这两个程序时，安装脚本不会再去 GitHub 下载。
