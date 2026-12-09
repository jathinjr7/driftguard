.PHONY: help install test cov lint format typecheck run review drift rules docker tf-validate clean

help: ## list available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

install: ## install runtime + dev dependencies
	pip install -r requirements-dev.txt

test: ## run the test suite
	python -m pytest

cov: ## run tests with coverage
	python -m pytest --cov=driftguard --cov-report=term-missing --cov-report=html

lint: ## ruff lint + format check
	ruff check driftguard tests
	ruff format --check driftguard tests

format: ## apply ruff fixes and formatting
	ruff check --fix driftguard tests
	ruff format driftguard tests

typecheck: ## mypy
	mypy driftguard

run: ## start the API on :8080
	uvicorn driftguard.app:app --host 0.0.0.0 --port 8080 --reload

review: ## review the bundled risky plan (exits 1 on purpose)
	python -m driftguard.cli review fixtures/plan-risky.json

drift: ## run the bundled drift sample
	python -m driftguard.cli drift fixtures/drift-sample.json

rules: ## print the policy ruleset
	python -m driftguard.cli rules

docker: ## build the container image
	docker build -t driftguard:2.0.0 .

tf-validate: ## format and validate the Terraform
	cd infra/terraform && terraform fmt -check -recursive && terraform init -backend=false && terraform validate

clean: ## remove caches
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage
