# IoT Firmware Fuzzing Lab

一个面向 Linux IoT 固件的模糊测试实验系统。当前版本参考 Greenhouse 的核心思路，把“固件解包、rootfs 分析、单服务重托管、HTTP 种子生成、HTTP fuzz、crash 初筛”串成一条可复用流程。

> 只测试你拥有、被授权测试，或厂商公开发布且允许研究的固件。不要把这套流程用于未授权设备或公网目标。

## 1. 系统能力

当前已经具备：

- 固件解包：调用 `binwalk`，并支持老式 `squashfs-lzma` 固件的 `sasquatch` fallback。
- rootfs 分析：识别架构、Web 服务、Web 根目录、启动脚本和 D-Link 特征。
- Greenhouse-lite 重托管：按固件画像生成 QEMU user-mode 单服务启动脚本。
- 种子生成：从 Web 文件、HNAP 接口、上传/配置/诊断类危险端点生成 HTTP seed。
- HTTP fuzz：支持 static、dynamic、hnap、danger、all 多种模式。
- crash 初筛：用 health-check 区分普通 500/timeout 和“服务已挂”的 crash candidate。
- 自动重启 fuzz：发现 crash 后重启服务继续跑，适合长时间采样。
- 批量 smoke test：对多个 rootfs 自动重托管并验证健康路径。

当前已经跑通的样例：

- D-Link DIR-300 NRU B1/B2/B3 2.06：发现 `/upload_config._int` 和 `/fwupload.cgi` 两类可复现服务崩溃候选。
- D-Link DIR-815 RevA 1.04B04：可重托管，可 fuzz，暂未发现 crash。
- D-Link DIR-645 RevA 1.04.B12：可重托管，HNAP 可访问，可 fuzz，暂未发现 crash。

## 2. 推荐环境

建议在 WSL Ubuntu 22.04 里运行，不建议直接在 Windows 原生跑 QEMU/binwalk/sasquatch 这条链路。

重要经验：

- 项目放在 WSL Linux 文件系统中，例如 `~/projects/Iot`。
- 不要放在 `/mnt/d/...` 再创建 `.venv`，容易遇到 `Operation not permitted`、符号链接和权限问题。
- Windows 浏览器访问 WSL 服务时通常用 `http://127.0.0.1:8080/...`。

安装依赖：

```bash
sudo apt update
sudo apt install -y \
  python3 python3-pip python3-venv \
  binwalk squashfs-tools p7zip-full u-boot-tools \
  qemu-user qemu-user-static binfmt-support \
  file curl wget unzip git \
  gdb-multiarch strace ltrace patchelf \
  afl++ build-essential
```

创建 Python 环境：

```bash
cd ~/projects/Iot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m iotfuzz.cli --help
```

如果你的固件是老式 LZMA squashfs，系统自带 `unsquashfs` 可能会报 `lzma uncompress failed`。这时安装 `sasquatch`：

```bash
mkdir -p ~/tools
cd ~/tools
git clone --depth 1 https://github.com/devttys0/sasquatch.git
cd sasquatch
curl -L -o squashfs4.3.tar.gz https://downloads.sourceforge.net/project/squashfs/squashfs/squashfs4.3/squashfs4.3.tar.gz
tar -zxf squashfs4.3.tar.gz
cd squashfs4.3
patch -p0 < ../patches/patch0.txt
cd squashfs-tools
make clean || true
make EXTRA_CFLAGS='-fcommon'
```

`iotfuzz` 会优先查找常见路径里的 `sasquatch`/`unsquashfs`。

## 3. 固件来源

适合学习和测试的固件来源：

- 厂商官网公开下载页，例如 D-Link、TP-Link、Netgear、Tenda 等的历史固件页面。
- 设备厂商 GPL source/firmware archive。
- 你自己拥有的路由器、摄像头、网关设备的官方升级包。
- 公开漏洞复现文章中明确给出版本号的旧固件。

下载后统一放到：

```text
firmware/raw/
```

固件、解包结果、fuzz 结果默认不会提交到 Git 仓库。

## 4. 单固件完整流程

下面以 `router.bin` 为例。

### 4.1 解包和分析

```bash
mkdir -p firmware/raw results
cp /path/to/router.bin firmware/raw/router.bin

python -m iotfuzz.cli pipeline --force firmware/raw/router.bin
```

如果自动 pipeline 没有识别到 rootfs，可以手动找：

```bash
find firmware/extracted -maxdepth 5 -type d \( -name squashfs-root -o -name sasquatch-rootfs -o -name rootfs \)
```

单独分析 rootfs：

```bash
ROOT=firmware/extracted/<firmware>/sasquatch-rootfs
python -m iotfuzz.cli analyze "$ROOT" -o results/<firmware>/analysis.json
```

### 4.2 生成重托管计划

```bash
python -m iotfuzz.cli plan-rehost "$ROOT" -o results/<firmware>/rehost_plan.json
```

重点看：

- `profile`：系统识别出的固件画像。
- `architecture`：例如 `mipsel`、`mips`、`arm`。
- `health_paths`：启动后用于判断服务是否活着的路径。
- `interventions`：类似 Greenhouse 的运行时修补动作，例如 mock session、启动 xmldb、生成配置。

### 4.3 自动重托管

```bash
python -m iotfuzz.cli auto-rehost "$ROOT" \
  -o results/<firmware>/auto_rehost \
  --startup-timeout 8
```

如果成功，会写出：

```text
results/<firmware>/auto_rehost/run_service.sh
results/<firmware>/auto_rehost/auto_rehost.json
```

也可以手动启动：

```bash
sudo bash results/<firmware>/auto_rehost/run_service.sh
```

然后验证：

```bash
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/pic/tail.gif
```

### 4.4 生成高收益 seeds

```bash
python -m iotfuzz.cli seedgen "$ROOT" -o results/<firmware>/seeds_plus
find results/<firmware>/seeds_plus -type f | sort
```

种子大致分为：

- 静态资源 seed：用于确认服务是否可达。
- HNAP seed：适合 D-Link HNAP/soap 服务。
- danger seed：上传配置、升级固件、诊断、命令参数等更容易触发 bug 的接口。

### 4.5 普通 HTTP fuzz

```bash
python -m iotfuzz.cli fuzz-http results/<firmware>/seeds_plus \
  -o results/<firmware>/fuzz_danger_200 \
  --mode danger \
  -n 200 \
  --timeout 1.0 \
  --health-path /pic/tail.gif \
  --stop-on-crash
```

输出目录：

```text
results/<firmware>/fuzz_danger_200/summary.json
results/<firmware>/fuzz_danger_200/interesting/
results/<firmware>/fuzz_danger_200/timeouts/
results/<firmware>/fuzz_danger_200/crashes/
```

判断标准：

- HTTP 500 不一定是 crash，只能算 interesting。
- fuzz 请求失败后，health-check 也失败，才保存为 crash candidate。
- crash candidate 仍需 replay、日志和调试器确认。

### 4.6 自动重启 fuzz

长跑建议用 restart-aware runner：

```bash
python -m iotfuzz.cli fuzz-http-restart "$ROOT" results/<firmware>/seeds_plus \
  -o results/<firmware>/fuzz_restart_danger \
  --mode danger \
  -n 1000 \
  --timeout 1.0 \
  --health-path /pic/tail.gif \
  --max-restarts 20
```

它会在发现 crash candidate 后重启服务继续跑，并输出：

```text
results/<firmware>/fuzz_restart_danger/restart_fuzz_summary.json
results/<firmware>/fuzz_restart_danger/crashes/
```

### 4.7 复现和归档

复现单个请求：

```bash
python -m iotfuzz.cli replay-http \
  results/<firmware>/fuzz_restart_danger/crashes/id_xxx.http \
  -o results/<firmware>/replay_one.response \
  --timeout 2.0 \
  --health-path /pic/tail.gif
```

对 crash/interesting 目录做去重摘要：

```bash
python -m iotfuzz.cli triage-http \
  results/<firmware>/fuzz_restart_danger/crashes \
  -o results/<firmware>/fuzz_restart_danger/triage.json
```

## 5. 批量测试流程

准备多个 rootfs 后：

```bash
python -m iotfuzz.cli batch-rehost \
  firmware/extracted/DIR-300NRU_B1B2B3_2.06/sasquatch-rootfs \
  firmware/extracted/DIR815A1_FW104b04_20191217_beta01/sasquatch-rootfs \
  'firmware/extracted/DIR-645_REVA_FIRMWARE_1.04.B12(0520184121)(0521100604)/sasquatch-rootfs' \
  -o results/batch_rehost_smoke \
  --startup-timeout 8
```

看汇总：

```bash
cat results/batch_rehost_smoke/batch_rehost.json
```

## 6. D-Link DIR-300 已验证示例

DIR-300 NRU B1/B2/B3 2.06 当前是最适合继续学习 crash 发现的样例。

```bash
ROOT=firmware/extracted/DIR-300NRU_B1B2B3_2.06/sasquatch-rootfs

python -m iotfuzz.cli seedgen "$ROOT" -o results/DIR-300NRU_B1B2B3_2.06/seeds_plus

python -m iotfuzz.cli fuzz-http-restart "$ROOT" \
  results/DIR-300NRU_B1B2B3_2.06/seeds_plus \
  -o results/DIR-300NRU_B1B2B3_2.06/fuzz_restart_danger_30 \
  --mode danger \
  -n 30 \
  --timeout 1.0 \
  --health-path /pic/tail.gif \
  --max-restarts 5
```

已观察到的 crash candidate：

```text
/upload_config._int
/fwupload.cgi
```

下一步建议对这两个请求做：

- 最小化触发样本。
- `strace`/`gdb-multiarch` 跟踪崩溃位置。
- 判断是 DoS、解析异常，还是可进一步利用的内存破坏。

## 7. 命令速查

```bash
python -m iotfuzz.cli --help
python -m iotfuzz.cli extract firmware/raw/router.bin
python -m iotfuzz.cli analyze "$ROOT" -o results/router/analysis.json
python -m iotfuzz.cli pipeline --force firmware/raw/router.bin
python -m iotfuzz.cli seedgen "$ROOT" -o results/router/seeds_plus
python -m iotfuzz.cli plan-rehost "$ROOT" -o results/router/rehost_plan.json
python -m iotfuzz.cli make-rehost "$ROOT" -o results/router/run_service.sh
python -m iotfuzz.cli auto-rehost "$ROOT" -o results/router/auto_rehost
python -m iotfuzz.cli batch-rehost "$ROOT1" "$ROOT2" -o results/batch_rehost
python -m iotfuzz.cli fuzz-http results/router/seeds_plus -o results/router/fuzz --mode danger -n 200 --health-path /pic/tail.gif
python -m iotfuzz.cli fuzz-http-restart "$ROOT" results/router/seeds_plus -o results/router/fuzz_restart --mode danger -n 1000 --health-path /pic/tail.gif
python -m iotfuzz.cli replay-http results/router/fuzz_restart/crashes/id_xxx.http -o results/router/replay.response
python -m iotfuzz.cli triage-http results/router/fuzz_restart/crashes -o results/router/triage.json
```

## 8. 常见问题

### venv 在 `/mnt/d` 创建失败

现象：

```text
Operation not permitted: '.venv/bin/python3'
ensurepip returned non-zero exit status
```

处理：

```bash
mkdir -p ~/projects
cp -a /mnt/d/py_codes/Iot ~/projects/Iot
cd ~/projects/Iot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 固件下载证书报错

如果厂商旧站点证书链异常，可以先更新证书：

```bash
sudo apt install -y ca-certificates
sudo update-ca-certificates
```

研究环境中临时下载旧固件可用：

```bash
wget --no-check-certificate <url> -O firmware.zip
```

下载后用 `file`、`sha256sum`、`binwalk` 确认文件确实是固件。

### rootfs 是空目录

先检查：

```bash
du -sh "$ROOT"
binwalk firmware/raw/router.bin
```

如果看到老式 `Squashfs filesystem, compression:lzma`，优先尝试 `sasquatch`。

### 浏览器打不开 `127.0.0.1:8080`

说明服务没有启动或已经崩溃。先在 WSL 里查：

```bash
ss -ltnp | grep 8080 || true
curl -i http://127.0.0.1:8080/pic/tail.gif
```

如果没有监听，重新跑：

```bash
sudo bash results/<firmware>/auto_rehost/run_service.sh
```

### 500 是不是漏洞

不是。500 只能说明服务端处理异常。只有满足下面条件才更接近 crash：

- fuzz 请求导致 timeout/connection reset/refused；
- 随后访问 health path 也失败；
- 重启服务后同一个请求可复现；
- 调试器或日志能确认进程崩溃。

## 9. 和 Greenhouse 的关系

Greenhouse 的核心价值是“单服务重托管 + 自动运行时干预 + 面向固件 Web 服务的动态测试”。本项目目前实现的是 Greenhouse-lite：

- 不追求一次性模拟整台设备。
- 优先把一个 Web 服务在 QEMU user-mode 里跑起来。
- 针对固件家族沉淀 profile/intervention。
- 先用 HTTP fuzz 找服务崩溃候选，再进入人工漏洞分析。

更详细的设计记录见：

```text
docs/greenhouse_lite.md
```

原项目参考：

```text
https://github.com/sefcom/greenhouse
```
