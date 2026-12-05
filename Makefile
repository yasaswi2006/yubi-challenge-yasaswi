IMAGE ?= yubi-vaudit
N ?= 20000

.PHONY: run local test demo bench clean

## One command: build the pinned image, run tests + end-to-end demo (< 3 min)
run:
	docker build -t $(IMAGE) .
	docker run --rm $(IMAGE)

## Same thing without Docker (Python >= 3.11), in an isolated venv
local: .venv/ok
	.venv/bin/python -m pytest -q
	PYTHONPATH=src .venv/bin/python -m vaudit demo --n $(N) --out out

.venv/ok: requirements.lock
	python3 -m venv .venv
	.venv/bin/pip install -q --require-hashes --no-deps -r requirements.lock
	touch .venv/ok

test: .venv/ok
	.venv/bin/python -m pytest -q

demo:
	PYTHONPATH=src python3 -m vaudit demo --n $(N) --out out

## Full-day load: 100,000 calls, 1 worker vs all cores
bench:
	PYTHONPATH=src python3 -m vaudit bench --n 100000 --out out

clean:
	rm -rf out .venv
