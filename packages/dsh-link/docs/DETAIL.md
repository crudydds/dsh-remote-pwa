# dsh-link

IPv6 直连远程访问：为本机 DSH 换一张**可信任证书**、换一个**公网 IPv6 监听**，让手机在任意网络
直接连回这台电脑，不需要内网穿透、不需要中转服务器。

## 它做什么

1. 在设置页「远程访问」里点「绑定手机」，插件向登记服务申请一个 **8 位主机码**（并给出二维码载荷）。
2. 手机扫码确认后，插件拿到主机令牌，选出本机**稳定的**公网 IPv6 地址（跳过临时地址与已废弃地址），
   把 AAAA 记录指向它。
3. 通过 DNS-01 签发证书（`acme-client`，默认 Let's Encrypt），证书与私钥存放在
   `$DSH_HOME/dsh-link/`（目录 `0700`、文件 `0600`）。
4. 用 `ctx.configEditor.edit()` 整行改写三行配置——`webserver`（地址/端口/证书）、
   `web-runtime`（`publicUrl`）、`connection`（`trustedHosts`）——**不重启 dsh 进程**。
5. 地址变化（连续两次读到同一新地址才处理）、证书剩余不足 `renewBeforeDays` 天时自动续期并重载监听。

## 状态与降级

`unbound → awaiting_approval → bound → issuing_cert → ready`。
降级原因只是标记，不会拆掉**已生效**的监听：

| 原因 | 含义 |
| --- | --- |
| `no_ipv6` | 没有可用的公网 IPv6，保留原配置 |
| `dns_error` | AAAA 记录写入/等待失败 |
| `acme_error` | 证书签发或续期失败 |
| `server_unreachable` | 登记服务不可达（心跳退避 1→2→…→300 秒） |
| `config_error` | DSH 拒绝了本地三行配置写入 |
| `revoked` | 服务端撤销了主机令牌，需重新绑定 |

## 远程方法

设置页卡片与 `curl` 走同一组**精确 Fetch 路由**（框架强制 owner，其他主体 403）：

```
POST /api/dshLink/status            当前状态快照
POST /api/dshLink/bind              开始绑定（返回主机码/二维码载荷）
POST /api/dshLink/unbind            解绑（丢弃令牌与身份）
POST /api/dshLink/revokeAllDevices  撤销全部远程浏览器会话（轮换凭据密钥）
POST /api/dshLink/probe             服务端可达性探测
```

响应形如 `{ ok: true, action, data, at }`，失败为 `{ ok: false, action, error: { code, message } }`。

## 配置

```yaml
- id: dsh-link
  name: dsh-link
  config:
    server: https://api.example.com   # 登记服务根地址（必填）
    port: 3080                        # 对外监听端口 1..65535
    interface: auto                   # 或指定网卡名
    addressPollSec: 60                # 10..3600
    renewBeforeDays: 30               # 1..90
```

## 限制（方案 II）

本插件只负责「本机的监听地址 + 证书」。**设备身份、Passkey、会话**都在 Remote 连接插件里：
「撤销全部设备登录」只是轮换远程浏览器 cookie 的签名密钥，凭据记录改写后 DSH 若未重载
`@deepseek-ai/dsh-client-remote-connection` 行，旧 cookie 会一直有效到下一次重启——
卡片会提示「重启 DSH」。换绑监听会断开所有**已建立**的连接（webserver 重载会 destroy 升级后的
socket），前端需重连。
