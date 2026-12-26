# Evaluation shortcuts. `make daily` runs the whole daily routine and regenerates the report.
# Override the interpreter or the model if needed: make daily MODEL=claude-opus-5-5

PYTHON ?= .venv/bin/python
SPLIT  ?= all
MODEL  ?=
MODEL_ARG = $(if $(MODEL),--model $(MODEL))

.PHONY: daily collect rules noweb report check injection test help

help:
	@echo "make daily    collect today's domains (AI with web on day 0), run rules and ai-noweb, write the report"
	@echo "make collect  only the daily collection, with --run-ai"
	@echo "make rules    recompute the rule-based detector on every snapshot"
	@echo "make noweb    run the AI without web search on domains that have no result yet"
	@echo "make report   regenerate results/report.md (SPLIT=all|test|dev, default all)"
	@echo "make check    regression check against eval/thresholds.json"
	@echo "make injection  prompt-injection tests, with and without defences (about 240 AI calls the first time)"
	@echo "make test     offline tests"

daily: collect rules noweb report

collect:
	$(PYTHON) -m eval.collect --run-ai $(MODEL_ARG)

rules:
	$(PYTHON) -m eval.run --detector rules

noweb:
	$(PYTHON) -m eval.run --detector ai-noweb $(MODEL_ARG)

report:
	$(PYTHON) -m eval.metrics --split $(SPLIT)

check:
	$(PYTHON) -m eval.metrics --check

injection:
	$(PYTHON) -m eval.injection $(MODEL_ARG)

test:
	$(PYTHON) -m pytest -q
