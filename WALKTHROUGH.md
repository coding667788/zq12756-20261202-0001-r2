# 手算用例：三个服务 A → B → C

输入见 `example_three_services.json`。两个隔离区：A、B 在 z1，C 在 z2；
句柄 h1、h2；动作 read、write、exec。

| # | 声明 | 内容 |
|---|------|------|
| 1 | allow A | {read, write} × {h1, h2} |
| 2 | delegate A | {read} × {h1, h2} |
| 3 | allow B | {read, exec} × {h1} |
| 4 | deny B | {exec} × {h1} |
| 5 | delegate B | {read, exec} × {h1} |
| 6 | allow C | {read, write} × {h1, h2} |
| 7 | deny C | {write} × {h1} |

## 第 1 步：A（z1）

- 首步传入范围 = 本地允许 = {(read,h1), (read,h2), (write,h1), (write,h2)}
- 无禁授 → **有效** = 上述 4 项，隔离标签均 z1
- 可委托子集 = {read}×{h1,h2} → **传出** = {(read,h1), (read,h2)}
- write 在 A 本地有效，但不可委托，出不了 A

## 第 2 步：B（z1）

- 传入 = {(read,h1), (read,h2)}
- 本地允许 ∩ 传入 = {(read,h1)}（exec 不在传入范围）
- 禁授 (exec,h1) 本就进不来，仍然记录为命中
- **有效** = {(read,h1)}，标签 z1
- 可委托 = {read, exec}×{h1} → **传出** = {(read,h1)}

## 第 3 步：C（z2）

- 传入 = {(read,h1)}
- 本地允许 ∩ 传入 = {(read,h1)}（C 自己的 write 因传入范围没有而拿不到）
- 禁授 (write,h1) 不影响
- **有效** = {(read,h1)}，标签仍指向来源区 z1

## 边界

```
boundary(main) = { (read, h1) @ z1 }
```

要点：交集沿链单调收窄——write 止于 A 的可委托子集，exec 止于 B 的禁授，
C 的本地 write 因传入范围收窄而失效；隔离标签随委托流动，记录动作的来源区。

复现：`python scopeclosure.py example_three_services.json`
（`verify` 查询会独立重算每步集合及标签，并核对 expect 边界。）
