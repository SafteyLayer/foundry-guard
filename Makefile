.PHONY: test demo benchmark

PYTHON ?= python
PYTHONPATH := src

test:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m unittest discover -s tests -v

demo:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m foundry_guard

benchmark:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) examples/run_benchmark.py
