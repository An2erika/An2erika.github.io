---
title: 试图驯服CyberChef离线版
date: 2026-12-3 13:20:00
tags:
  - 踩坑
  - 前端
  - 工具
categories:
  - 鼓捣
description: 蜡枪头
---

> CyberChef离线版经常抽风


## 一、到底怎么坏的

F12 打开控制台，随便跑一个URL Decode，输出区有

```
Failed to execute 'importScripts' on 'WorkerGlobalScope':
The script at 'file:///D:/CyberChef/modules/URL.js' failed to load.
```

即后台读取 `D:\CyberChef\modules\URL.js` 这个文件，被浏览器驳回。
如果换成栅栏密码，报错就变成 `.../modules/Ciphers.js`；换成压缩数据，变成 `.../modules/Compression.js`。文件名变，错误方式不变。
原因应该出在浏览器不让读取。

## 二、CyberChef 的两兄弟

CyberChef把操作的实现分了两拨：

- **欧尼酱**：From Base64、ROT13、To Hex、MD5 这些基本的功能直接编译进 `assets/main.js`（13.7 MB那块），页面一加载就全在内存里；
- **欧豆豆**：URL、Ciphers、Hashing、Crypto、Compression、Encodings、Image、OCR、PGP、Regex……一共 23 个模块，平时没有预存在页面里，存放在 `modules/*.js`；使用时，才由后台线程处理：

```js
t().importScripts(`${t().docURL}/modules/`${r}.js`)
```

这行代码在 `main.js` 里是独一份，整个文件就这一处 `modules/`。
按照设计理念按需加载，网页版体验好很多，离线版响应常出问题。

## 三、file:// 是个什么身份

网页版使用时，地址是 `https://gchq.github.io/CyberChef`，由后台线程去拉 `https://.../modules/URL.js`，同源、跨域都正常。
把包下载到本地，双击 `CyberChef_v11.6.0.html`，地址栏变成 `file:///D:/CyberChef/CyberChef_v11.6.0.html`。

对浏览器来说，`file://` 就是不透明来源——opaque origin
浏览器对这类页面的后台线程执行一条规则：
- 只能加载 `blob:`、`data:`、同源 `http(s)` 的脚本——报错会是 `failed to load`，而不是 404

## 四、列表为什么看上去那么健康

打开页面，正常的网页操作都在菜单——这些操作的名称、参数定义、分类，都编译进了 `main.js`
但真正的实现代码在那 23 个 `modules/*.js` 里_〆(´Д｀ )

## 五、魔法棒为什么不跳了

离线版里，魔法棒按下去要么没反应，要么会在输出区出现 `importScripts` 报错。
原因是他本来会“拟运行”尝试解法，但由上进后台进程都会出现`importScripts`

但是那串数据刚好是 Base64 或者十六进制，这些在内存里的操作他就能推出来(￣ ‘i ￣;)

## 六、官方的态度：这不是 bug，这是特性

早有人提过issue：https://github.com/gchq/CyberChef/issues/2785——本地模式解析 X.509 证书，齿轮转半天没结果。
维护者的回应则是“从本地文件系统运行**从来不是**官方支持的行为”，so won't Fix  (′д｀σ)σ气笑了
——去用 Docker，或者 `npx serve` 起个本地服务，他们如是说。

而README 第 152 行是这么写的：
- Due to this feature, CyberChef can be downloaded and run locally. You can use the link in the top left corner of the app to download a full copy of CyberChef and **drop it into a virtual machine**, share it with other people, or **host it in a closed network**.
——由于所有计算都在本地做，所以 CyberChef **可以下载下来本地运行**，你可以把它丢进虚拟机、分享给别人、或者**放在隔离网络里用**。

## 七、尝试
刚开始尝试把模块源码变成 `URL.createObjectURL(new Blob([源码]))`，把这个地址丢给后台线程
但实测后发现——页面在 `file://` 下创建的 blob 地址为`blob:null/8f3c...`。那个 `null`则是因为页面本身没有来源，导致blob 也就没有来源，最终使后台线程拿到这个地址去 `importScripts`，
因此模块源码只能跟着后台线程的源码字符串一起进去

小结一下——CyberChef 是**先拼一串源码字符串，再包成 Blob，再 new Worker** 的。只要在「包成 Blob」时进行操作，就等价于在后台线程源码最前面插了一段代码——`main.js` 一个字都不用碰，shim 只有 1.4 KB

此外还碰到的情况：CyberChef 输出框里本来就有模板占位文本（一堆 `abc 0 sort 1` 之类），空判定会立刻假阳性。要固定等待后判定为 `startsWith`。

## 八、焊死…

暴力出奇迹——既然浏览器不让后台线程去读那些 js 文件，那就把 23 个模块的源码，直接塞进后台线程自己的源码里（）

具体有三步：
1. 把 `modules/` 下 23 个 js 的源码原文，打包成一个 `window.__CC_MODS = { "URL": "<源码>", "Ciphers": "<源码>", ... }` 的大文件（30 MB）；
2. 页面加载时，拦截 `window.Blob` 的构造。CyberChef 是把后台线程的源码拼成一个字符串、包成 Blob、再交给 `new Worker()` 的，因此在这个字符串前面，把上面那张模块表当 importScripts 的影子实现塞进去；
3. 在后台线程里，把 `self.importScripts` 换掉：URL 结尾是 `/modules/名字.js` 的，直接从表里取出源码 `eval` 执行，其余请求原样透传给浏览器。

BTW 30MB的额外JS使冷启动从 1.0 秒涨到 2.1 秒，CyberChef 升级得重新打一遍补丁（；´д｀）ゞ

## 九、离线

所以离线就是要——运行时允许本地资源被使用啊喂(ノ｀Д)ノ
