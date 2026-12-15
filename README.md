# SakuPlugin

本仓库用于收录 SakuGame 的官方扩展插件与接口文档，不定期更新。  
SakuGame 原生仅内置 Steam 数据源，如需接入其他平台数据源或外部启动器，可安装对应插件或按接口文档自行扩展。

## 安装方式

1. 在 Releases 下载所需插件的 `.zip` 压缩包
2. 在 SakuGame 中进入 **设置 → 扩展插槽 → 打开插件目录**
3. 将压缩包解压后放入 `SakuPlugin/`，确保一级子目录下直接包含 `plugin.json`：
   ```text
   SakuPlugin/
   └─ locale-emulator/
      └─ plugin.json
   ```
4. 回到设置页点击 **重新扫描**（启动器插件需在插件配置中填写对应工具路径；Python 数据源插件需本机已安装 Python 3）

## 本仓库收录插件

- **locale-emulator**：Locale Emulator 转区启动器联动
- **mtool-launcher**：MTool 启动器联动

## 社区第三方插件（由第三方作者独立维护，按需自取）

- [MioneArua/DLsite-DMM-Metadata](https://github.com/MioneArua/DLsite-DMM-Metadata) `[18+]`：为 SakuGame 扩展 DLsite / DMM(FANZA) 数据源与词表
