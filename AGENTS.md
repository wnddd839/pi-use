# pi-codex 开发规范

- 写或审查 Go 代码前，按仓库的 Go 版本对照 `docs/standards/modern-go-guidelines.md`。这是从 `codebuddy-proxy` 引入的 JetBrains Modern Go 规范，授权见同目录 `jetbrains-LICENSE`。
- `go.mod` 是 Go 版本的准绳。本项目保持 Go 1.26+、标准库实现、零外部 Go 依赖。程序入口放 `cmd/`，协议和业务逻辑放 `internal/`。
- 新增或修改的 Go 代码优先使用适用的现代写法。不为符合写法而批量重构；修改 JSON tag、HTTP 路由或持久化格式前，验证现有客户端和旧数据的兼容性。架构及接口约定见 `DESIGN.md`。
- 提交前用 `gofmt` 格式化修改的 Go 文件，运行相关回归、`go vet ./...` 和 `go test -race ./...`；管理台脚本改动另跑 `node --test e2e/admin-ui.test.mjs`。审查全仓现代化建议可用只读的 `go fix -diff ./...`，不直接应用其补丁。
- 每次向 GitHub `main` 推送代码更新时，同步发布对应的 GitHub Release。沿用现有版本号和发布包命名规则，附上更新说明和构建产物，核对标签指向本次提交并确认附件可下载。
