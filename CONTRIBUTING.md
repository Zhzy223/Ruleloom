# 贡献规则

1. 修改 `custom/` 名单或 `recipes/` 配方。说明来源、许可和路由理由，尽量只匹配必要的主机。
2. 在 `tests/golden/probes.yaml` 加一个应命中和一个不应命中的例子。涉及优先级时补 `first_miss`。
3. 提交前运行以下检查。PR 请附脱敏后的复现步骤。

```sh
uv sync --locked
uv run --locked pytest -q
uv run --locked ruff check src tests
uv run --locked ruff format --check src tests
```
