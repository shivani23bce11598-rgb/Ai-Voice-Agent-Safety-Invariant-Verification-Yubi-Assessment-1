PY ?= python3
export PYTHONPATH := src

.PHONY: run test bench scale docker
run:            ## tests + audit of 5k generated calls + quality tables + benchmark (< 1.5 min)
	$(PY) -m pytest -q
	$(PY) -m voiceaudit demo
test:
	$(PY) -m pytest -q
bench:
	$(PY) -m voiceaudit bench -n 20000
scale:          ## 100k calls (one simulated day) end-to-end, file in -> report out
	$(PY) -m voiceaudit generate outputs/day.jsonl -n 100000 --seed 1
	time $(PY) -m voiceaudit audit outputs/day.jsonl --workers 2
docker:
	docker build -t yubi-voice-audit . && docker run --rm yubi-voice-audit
