# FUNLOADER

一个面向 **Android 8.1 / LSPosed** 的 KeyAttestation Bootloader 状态伪装模块（反 Momo 检测）。

- 模块名称：**FUNLOADER**
- 包名：`com.swyefun.funloader`
- 入口：`com.swyefun.funloader.HookEntry`
- 作用域：`io.github.vvb2060.mahoshojo`（Momo）

## 原理

在 Momo 进程内 hook `android.security.keystore.AndroidKeyStoreSpi` 的：

- `engineGetCertificate(String)`
- `engineGetCertificateChain(String)`

当检测到证书带有 KeyAttestation 扩展（OID `1.3.6.1.4.1.11129.2.1.17`）时：

1. 改写 TEE 的 RootOfTrust（tag 704）：`deviceLocked = TRUE`、`verifiedBootState = Verified`；
2. 写入 `osVersion = 81000`（Android 8.1）；
3. 用内嵌的 AOSP software attestation keybox 重签叶证书；
4. 返回伪造的叶证书和 keybox 证书链。

## 使用

1. 安装签名 APK：`FUNLOADER.apk`
2. 在 LSPosed 管理器中启用 **FUNLOADER**；
3. 勾选作用域 **Momo**（`io.github.vvb2060.mahoshojo`）；
4. 重启或强行停止 Momo 后打开。

在测试设备（vivo U1，Android 8.1）上，启用后 Momo 的 `Bootloader 未锁定` 消失，日志出现：

```
FUNLOADER: loading hooks in io.github.vvb2060.mahoshojo process=io.github.vvb2060.mahoshojo
FUNLOADER: forged attestation leaf, issuer=..., T=TEE
FUNLOADER: engineGetCertificateChain replaced len=2
```

## 构建

需要 Windows PowerShell、JDK 17、Android SDK（build-tools 30.0.3、platform android-33）和 Python 3。

```powershell
.\build.ps1
# 输出：build\signed.apk
```

`build.ps1` 默认使用以下路径，可根据本机环境调整：

- Android SDK：`D:\android-sdk`
- JDK：`C:\Program Files\Java\jdk-17`
- Python：`C:\msys64\mingw64\bin\python3.exe`

## 说明

- 模块直接内置了来自 TrickyStoreOSS 的 AOSP software attestation keybox（EC 链中间证书较早过期）；在部分严格校验证书有效期的环境中可能需要替换为可用的硬件 keybox。
- 仅用于安全研究与个人设备环境测试。
