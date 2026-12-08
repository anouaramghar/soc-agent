.RECIPEPREFIX = >
.PHONY: install test lint fmt lab-up lab-down lab-check

# Pass the repo's .env to docker compose when it exists (SOC_WEBHOOK_TOKEN, T04).
LAB_ENV := $(if $(wildcard .env),--env-file .env)

install:   ## install all dependencies
> uv sync

test:      ## run the tests
> uv run pytest -q

lint:      ## check code style
> uv run ruff check .
> uv run ruff format --check .

fmt:       ## auto-fix code style
> uv run ruff check --fix .
> uv run ruff format .

lab-up:    ## start the Docker lab (builds the images the first time)
> docker compose $(LAB_ENV) -f lab/docker-compose.yml up -d --build

lab-down:  ## stop the Docker lab
> docker compose $(LAB_ENV) -f lab/docker-compose.yml down

lab-check: ## Day 1 lab checks: RAM < 2.2 GB, agent Active, attacker -> target 200
> scripts/lab_check.sh
