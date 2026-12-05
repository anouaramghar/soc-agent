.RECIPEPREFIX = >
.PHONY: install test lint fmt lab-up lab-down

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

lab-up:    ## start the Docker lab
> docker compose -f lab/docker-compose.yml up -d

lab-down:  ## stop the Docker lab
> docker compose -f lab/docker-compose.yml down
