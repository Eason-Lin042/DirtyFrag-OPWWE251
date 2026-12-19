# DirtyFrag (OPWWE251 32-bit)

面向 OnePlus Watch 3 (`OPWWE251`, `OPWWE251_11_A.165`, `5.15.185-android14-11-maybe-dirty`, 32 位 `armeabi-v7a` 用户态) 的临时 root 与 Whizuku 配套守护进程项目。

## 目录结构

```text
DirtyFrag/
├── app/
│   ├── AndroidManifest.xml          # Direct Boot 支持与手表应用配置
│   └── src/df/root/
│       ├── MainActivity.java        # 手表一键启动界面（可滚动日志）
│       └── ExploitRunner.java       # 启动原生二进制与释放守护进程
├── native/
│   ├── exp32.c                      # 主原生程序
│   ├── elf_parser32.h / .c          # ELF32 符号偏移解析
│   ├── aes256.h                     # AES-256 ECB 辅助实现
│   ├── libcxx32.S                   # Thumb-2 入口（gettid + getuid32）
│   ├── splicehelper32.S             # 32 位静态辅助程序
│   ├── bootstrap32.c                # uid 0 命令守护进程
│   └── android_env32.h              # 设备完整 Android 环境变量表
├── prebuilt/
│   └── dfroot.ko                    # 预编译内核模块（android14-5.15 KMI）
├── scripts/
│   └── test_daemon.sh               # 通过 adb 测试守护进程命令通道
├── build.sh                         # 一键从源码构建 / 安装 / 运行
└── build/                           # 构建产物目录（已加入 .gitignore）
```

## 构建与安装

依赖：Android NDK 30、`build-tools` 37、`platforms/android-34`、JDK 17、Python 3。
默认自动查找 `ANDROID_SDK_ROOT`（未设置时回退到 `/d/Android/SDK`），签名文件默认使用根目录下的 `dfroot.keystore`（未入库，不存在时自动生成本地调试 keystore）。

```bash
bash build.sh            # 从源码全量构建到 build/dfroot32.apk
bash build.sh --install  # 构建并 adb install -r 安装
bash build.sh --run      # 构建、安装、启动并查看 DFRoot32 日志
bash build.sh --clean    # 清理 build/
```

## 使用方式

App 安装后在手表端可独立运行：

1. 开机后直接打开手表上的 **“一键越狱”**（已启用 Direct Boot，支持开机后直接运行）。
2. 等待约 9 秒，屏幕输出 `退出码: 0` 且 `/dev/df` 与 `/data/local/tmp/dfroot_cmd.sh` 就绪。
3. 所有改动仅存在于页缓存，重启后自动恢复，需要重新运行一次。

通过 adb 验证守护进程：

```bash
bash scripts/test_daemon.sh
```

## 守护进程通信协议与 Whizuku 适配

`bootstrap32.c` 启动后会将 `/data/local/tmp` 权限设为 `0777`，并按以下文件协议提供命令执行通道（轮询间隔 100ms）：

- `/data/local/tmp/dfroot_cmd.sh`（`0666`）：待执行脚本（最后创建，供客户端作为就绪标记）
- `/data/local/tmp/dfroot_req`：请求标记文件，守护进程检测到后立即删除并执行脚本
- `/data/local/tmp/dfroot_out.txt`（`0666`）：标准输出与标准错误合并输出
- `/data/local/tmp/dfroot_done`（`0666`）：脚本退出后创建的完成标记

关键适配说明：

1. **环境变量**：守护进程通过 `android_env32.h` 注入完整的 `ANDROID_ROOT` / `BOOTCLASSPATH` 等变量，确保 `app_process` 与 Shizuku/Whizuku 正常启动。
2. **SELinux 域**：执行脚本的子进程在 `exec` 前切换至 `u:r:shell:s0`，满足 `servicemanager` 用户态 AVC 检查。
3. **Whizuku 侧集成**：`Whizuku` 保留原有 `StarterActivity`（传统 `su` / ADB 启动），并独立新增 `DfrootRoot.kt`、`DfrootStarterActivity.kt`、`LaunchMethod.DFROOT` 以及首页 DirtyFrag 启动卡片与显隐开关。
4. **seccomp 稳定性**：`libcxx32.S` 先以 `__NR_gettid (224)` 过滤非 init 线程，再使用 `__NR_getuid32 (199)`，避免触发 `system_server` 对旧版 `getuid (24)` 的 seccomp 限制。
