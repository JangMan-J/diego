<div align="center">

<img src=".github/assets/diego-hex-pincer.png" width="85%" alt="Diego：数秒之内，在去符号的原生二进制中查找、追踪、对比和反编译单个函数">

**数秒之内，在去符号的原生二进制中查找、追踪、对比和反编译单个函数。**

[功能一览](#功能一览) · [快速上手](#快速上手) · [命令](#命令) · [工作原理](#工作原理)

[English](README.md) · **简体中文**

</div>

`diego` 回答 64 位 ELF、Mach-O 和 PE 二进制上的实际逆向工程问题——有哪些函数、谁调用谁、某个包用了哪些结构体和字符串、两个版本之间改了什么、某个例程的 C 伪代码长什么样——而不必等 Ghidra 花半小时对整个可执行文件做自动分析。目标文件以只读方式内存映射，磁盘上的文件保持原样。

适用于仍保留运行时元数据或 DWARF `.eh_frame` 展开表的未加密 64 位 `x86_64` 与 `arm64` 二进制。它不解压 `UPX` 壳，不还原 `garble` 抹掉的符号表，不分析 32 位目标，也不附加到运行中的进程。

## 功能一览

- **即时的函数与工具链查询。** 通过 `info` 和 `search`，在去符号二进制中列出检测到的源语言（`go`、`rust`、`c++`、`c`）、编译器与链接器签名、链接的运行时或分配器、函数范围，以及 `file:line` 来源。
- **覆盖去符号的 Rust、C++ 与 Cgo 混合二进制。** 在 Cgo 混合构建上，把互不重叠的 `.eh_frame` 过程、C++/Rust 虚表与 Go `pclntab` 例程合并（为每个函数判定 `abi-internal`、`abi0`、SysV、Win64、Apple Silicon 调用约定）；缺少 Go 元数据时，`--mode auto` 回退到仅用 `.eh_frame`。
- **全二进制调用导航。** 不启动 JVM，在一秒内跨越数十万函数追踪上游调用方（`callers`）和下游被调用方或闭包（`callees`），包括经 `.got` 槽位中转的调用。
- **从字符串找到使用它的代码。** `xref` 找出加载给定文本、正则匹配或数据地址的函数——直接引用、经一层指针表间接引用，或被折叠为 4–16 字节整数立即数内联在代码中；`function-at` 把代码地址映射到所在函数，`strings --xref` 在每个字面量旁列出引用它的函数。
- **为去符号二进制恢复名称与虚表。** 符号表幸存时还原 Rust（`v0` 与 legacy）和 C++ 符号名；从结构化日志/追踪元数据、C++ RTTI 虚表、字符串键注册表、Rust trait 对象虚表，以及单引用者/thunk 传播中为去符号函数命名；用 `vtables` 查看恢复出的类与 trait 槽位表。
- **字符串键分发表。** `dispatch` 恢复把字符串键映射到处理函数的静态表——命令、RPC 和插件注册表背后的常见形态；`--routers` 还会标出把同一输入与一族键逐一比较的函数。
- **类型、字符串与汇编查看。** 提取带字段偏移和标签的 Go 结构体定义（`types -k struct`）、接口分发绑定（`types --itabs`）、非 NUL 结尾的 UTF-8 字符串常量（`strings -f <fn>`），以及毫秒级原生汇编（`disasm`），并内联标注被调用方、`.got` 槽位、虚表和字符串切片。
- **无噪声的版本对比。** `diff <old> <new>` 比较两个构建，忽略平移的内存地址和对齐填充，只挑出逻辑、被调用方或常量真正变化的函数。
- **定向无头 Ghidra 反编译。** 反编译指定函数及可选的 `k` 跳被调用方邻域（`decompile -d <depth>`），在缓存的 `-noanalysis` `.gpr` 项目中预先填入 ABI 约定、`noreturn` panic/unwind 桩、`.got` 槽位、C++/Rust 虚表、Go 结构体与方法的 C 原型、16 字节 `(ptr, len)` 字符串头，以及 `ReferenceManager` 调用/数据交叉引用；项目可直接接入 `REA_GHIDRA_PROJECT_PATH`。

## 快速上手

`info`、`search`、`callers`、`callees`、`xref`、`function-at`、`dispatch`、`vtables`、`disasm`、`types`、`strings` 和 `diff` 独立运行，无运行时依赖。`decompile` 和 `seed-gpr` 使用本地 Ghidra 12.x 安装（`GHIDRA_INSTALL_DIR`）和 JDK 21+（`JAVA_HOME`）。从 crates.io 或 git 安装 `diego` 二进制：

```sh
cargo install diego-cli
```

在一个去符号的 Go 二进制里搜索目标函数，查看谁调用它，再只反编译这一个例程：

```sh
diego search ~/go/bin/app 'internal/config.*Load'
diego callers ~/go/bin/app 'example.com/app/internal/config.Load'
diego decompile ~/go/bin/app 'example.com/app/internal/config.Load'
```

```text
0xe1d9a40	0xe1d9d40	   768	example.com/app/internal/config.Load	internal/config/config.go:173
# callgraph built in 240.0 ms (950000 total edges) — 1 matches:
  ["direct_call"] example.com/app/internal/server.(*Server).loadConfig (0xe620b40) -> example.com/app/internal/config.Load @ 0xe620d20
```

首次 `decompile` 会在 `/var/tmp/$USER-diego/projects/` 下创建一个可复用的 `-noanalysis` Ghidra 项目：350+ MB 的二进制约需 15–20 秒；之后对同一二进制的反编译约 5–7 秒完成。

## 命令

| 命令 | 实际用途 |
| --- | --- |
| `diego info <bin>` | 报告容器格式、源语言、编译器/链接器签名、链接的运行时、代码区间，以及已命名/总函数数。 |
| `diego search <bin> [pattern]` | 按正则、字面子串（`-F`）或原始源文件路径（`-s`）定位函数。 |
| `diego callers <bin> <fn>` | 查看哪些例程直接调用 `<fn>`，或用 `-d <depth>` 向上游走调用链。 |
| `diego callees <bin> <fn>` | 查看 `<fn>` 调用的例程和闭包，再决定下一步反编译哪些辅助函数。 |
| `diego xref <bin> <string>` | 列出引用某字面量的函数（`-e` 用正则，`--va` 用数据地址）；`-u` 每个函数只出一行。 |
| `diego function-at <bin> <0xva...>` | 给出每个代码地址所在的函数（及偏移），例如 `strings` 打印的 `ref` 位置。 |
| `diego dispatch <bin>` | 恢复字符串到处理函数的表；`-m <regex>` 过滤键，`--routers` 加上字符串开关函数。 |
| `diego vtables <bin> [pattern]` | 列出恢复的 C++ RTTI 类虚表和 Rust `dyn Trait` 虚表（`-k cpp\|rust`），含槽位偏移和具体目标。 |
| `diego disasm <bin> <fn...>` | 打印原生 `x86_64`（`--syntax intel\|att`）或 `arm64` 汇编，标注被调用方、`.got` 目标、虚表和字符串。 |
| `diego types <bin> [pattern]` | 查看 Go 结构体布局（`-k struct`）、导出 C 头文件（`--c-header`），或列出接口表（`--itabs`）。 |
| `diego strings <bin> [-f <fn>]` | 从指定函数（`-f`）或所有只读数据节中提取可读 UTF-8 字面量；`-x` 附上引用函数。 |
| `diego diff <old> <new>` | 找出两个版本间新增、删除和修改的函数；加 `--decompile-modified` 直接读新的 C 代码。 |
| `diego decompile <bin> <fn...>` | 反编译具名函数、`0x<va>` 地址或正则匹配（`-e`），用 `-d <depth>` 展开被调用方，`-j <workers>` 并行。 |
| `diego seed-gpr <bin> [dir]` | 围绕函数选择器（`-f <fn>`）或包正则（`-m <regex>`）预置 `.gpr` 项目，`-d <depth>` 邻域展开，供 Ghidra GUI 或 `rea` 使用。 |
| `diego anchors <bin>` | 输出文档交叉引用锚点表（`schema: diego.anchors/1`，JSON）：二进制 sha256/sha16、符号、Go 类型/字段、vtable、分发表键与字符串字面量，带 VA/函数/来源信息；`-f <fn>` + `-d <depth>` 限定到函数/被调邻域。 |

在去符号二进制里找到某个请求名或错误消息背后的处理函数，再看它调用什么：

```sh
diego xref ./server 'config/reload' -u
diego callees ./server 0x4a2f10
```

比较一个服务的两个版本，过滤到某个子系统，并立即反编译变化的例程：

```sh
diego diff ./service-2.8.61 ./service-2.8.62 -m 'auth|config' --decompile-modified -o changes.c
```

把预置的包切片暴露给 `rea`，而不触发 Ghidra 的全二进制自动分析：

```sh
diego seed-gpr ~/go/bin/app -f 'example.com/app/internal/config.Load' -d 2
REA_GHIDRA_PROJECT_PATH=/var/tmp/$USER-diego/projects/app-810cd92324540c22/app.gpr \
  rea-run myseat 16 4 -- rea function ~/go/bin/app \
  --procedure 'example.com/app/internal/config.Load' --provider ghidra --json
```

## 工作原理

标准反汇编器在大型 Go 和 Rust 可执行文件上卡住，原因有二：用较新工具链或自定义链接脚本链接的 Go 二进制，经常过不了 Ghidra 内置的 Go 引导（例如 `.gopclntab` 被折进 `.lrodata`、`runtime.firstmoduledata` 字段靠 `.rela.dyn` 的 `R_*_RELATIVE` 重定位填充，或 `.go.buildinfo` 声明的 Go 版本比 Ghidra 自带的 JSON 快照更新）；而回退到通用递归反汇编，又得单线程爬遍几十上百 MB 的 `.text`。

`diego` 绕过这种爬行，直接从只读 `mmap` 读取二进制自带的函数边界表（`src/image.rs`）。在 Go 二进制上（`src/pclntab.rs`），它通过重定位后的指针解析 `moduledata` 和 `textsectmap`，用 `ftab` 校验 `maxpc - minpc`，再经 `rayon` 并行解码函数区间和 `file:line` 记录（包括 Go 1.27 和 1.28 构建）。RTTI 方面（`src/rtti.rs`），它既识别 Go 1.18–1.26 的 `typelinks`/`itablinks` 切片，也识别 Go 1.27+ 连续的 `typedesclen`/`itaboffset` 类型流，并传递性地跟随指针字段，让只被指针引用的结构体依然可见；还把 PC 相对地址加载与紧随其后的 Go `abi-internal` 长度寄存器配对，恢复没有 NUL 结尾的内联字符串。在非 Go 二进制上（`src/ehframe.rs`），它解码 DWARF `.eh_frame` 的 CIE/FDE 范围，并并行扫描非可执行数据节中 24 字节的 Rust `core::panic::Location` 描述符，既匹配 PIE 二进制中 RIP 相对的 `LEA` 引用，也匹配静态 `ET_EXEC` 二进制中 32 位立即数指针加载。语言、编译器、链接器和运行时识别（`src/toolchain.rs`）把节与加载器标记（`.go.buildinfo`、`.comment`、`.interp`、`.debug_gdb_scripts` 美化打印器条目、`.dep-v0`、`__lcxx_override`，以及静态 `ET_EXEC` 基址——如 `lld`/`mold` 的 `0x200000` 对 GNU `bfd`/`gold` 的 `0x400000`）与一趟 XOR 编码的并行签名扫描结合起来，识别 C++ 标准库（`libc++`、`libstdc++`）、分配器（`mimalloc`、`jemalloc`、`tcmalloc`）、`cgo` 和 C 库（`musl`、`glibc`），即使 `.comment` 和标准 `/rustc/` 路径已被剥离或重映射。

交叉引用（`src/xref.rs`）先从数据侧下手。`diego` 在非可执行节中定位目标文本的每次出现（对子串查询，还会找到包住它的、以 NUL 或控制字符为界的完整字符串），然后建立一跳数据槽位映射，找出指向这些地址的槽位：`(ptr, len)` 字符串头、C 字符串指针数组、`.got` 条目，以及包含它们的任何同构表的首行。一趟并行扫描遍历所有已恢复的函数，解码 PC 相对的 `LEA`/`MOV` 加载（x86-64）、`ADRP`+`ADD`/`LDR` 组合（arm64），以及非 PIE 可执行文件中的 32 位绝对立即数，报告每个落在目标或已映射槽位上的加载；对 4–16 字节的字面量查询，还有一趟配套代码扫描，捕捉编译器直接折进 `movabs`、`cmp`/`mov imm32` 或 `MOVZ`+`MOVK` 整数立即数的字符串。`dispatch` 在同一批节中扫描定长步幅（16 到 48 字节）的连续行，每行把一个可打印键与一个指向已恢复函数起点的指针配对；`--routers` 再加上加载五个以上、共享同一前缀族的不同键的函数。路由键的长度来自寄存器配对启发式，当字符串数据紧密排列、没有分隔符时可能截短或偏长；`xref` 给出的处理函数与字符串的关联不依赖这些长度。

函数命名与虚表恢复（`src/ehframe.rs`、`src/names.rs`）按优先级取材：幸存的符号（Rust 经 `rustc-demangle`、C++ 经 Itanium 解码器还原）、函数引用的结构化元数据记录（把 `module::path` 字符串与 `.rs` 文件路径配对的静态描述符，经 `.got` 或直接加载解析）、Itanium C++ RTTI 类虚表槽位、字符串键注册表条目、panic `Location` 的文件名主干，或 Rust trait 对象虚表槽位（为 `diego vtables` 记录具体类型的大小、对齐、`drop_in_place` 和方法槽位）。随后对调用图做一趟不动点遍历，把线索传播到跳转 thunk（`__thunk`）和只被单一调用方引用、且不出现在数据中的私有辅助函数（`__callee`）；没有任何证据的函数保留 `fn_0x<va>` 名称。要快速查看代码又不启动 JVM（`src/disasm.rs`），`diego disasm` 用 `iced-x86` 解码 `x86_64` 指令（`arm64` 的控制/地址指令直接解码），并内联标注调用目标、`.got` 间接引用、虚表、`(ptr, len)` 字符串切片和可打印 ASCII 立即数。

运行 `decompile` 或 `seed-gpr` 时（`src/ghidra.rs`），`diego` 展开一个有界的 `k` 跳被调用方邻域（`--depth`，默认 `1`），写出内嵌的 `DiegoHeadless.java` 脚本，再以 `-noanalysis` 和与容器匹配的处理器/编译器规格（`golang`、`gcc`、`windows` 或 `AppleSilicon`）调用 Ghidra 的 `analyzeHeadless`；`PATH` 上有 `rea-run` 时，通过它协调堆内存与 CPU 预留。在 Ghidra 内部，`DisassembleCommand` 以 `enableCodeAnalysis(false)` 在 `[start_va, end_va - 1]` 邻域区间上运行，为外部被调用方创建带 ABI 标记的 1 字节桩，把 Go/Rust/C++ 的 panic 与 unwind 桩标为 `noReturn`，使边界检查分支不破坏循环控制流；导入 C 结构体和按字展平的 Go 方法签名，定义 `StringDataType` 切片和 16 字节 `GoString` 头，把预解码的 `isa::visit_code_refs` 调用与数据边直接写进 Ghidra 的 `ReferenceManager`，标注 `.got`（`got.*`）、虚表（`vtable.*`）和 `go.type.*` / `go.itab.*` 符号，再把反编译分发给 `ParallelDecompiler` 工作线程。缓存项目存放在 `/var/tmp/$USER-diego/projects/`（非 Linux 主机上放在系统临时目录，避开 `GhidraURL` 拒绝的点前缀目录名）。邻域之外的函数在 `.gpr` 数据库中仍是轻量桩；全二进制的上游调用方查询请用 `diego callers`，即时可得。

## 从源码构建

需要 Rust 1.85+（`edition = "2024"`）；集成检查期间编译跨格式测试夹具，还需要 `PATH` 上有 `go`、`rustc` 和 `g++`：

```sh
cargo install --path .
cargo test
```

---

<div align="center">

[架构](kernel.md) · [不变量](invariants.md) · [术语表](glossary.md) · [MIT 许可证](LICENSE)

</div>
