.RECIPEPREFIX = >
.PHONY: install test lint fmt check-keys llm-test mitre lab-up lab-down lab-check block-test executor-test

# Pass the repo's .env to Compose and live tests when it exists.
LAB_ENV := $(if $(wildcard .env),--env-file .env)
# Use DOCKER="sudo docker" if your user is not in the docker group.
DOCKER ?= docker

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

check-keys: ## check the API keys in .env (never prints them)
> uv run python scripts/check_keys.py

llm-test:  ## check live model tool calling and verdicts
> uv run python -m scripts.test_llm_tools $(LLM_TEST_ARGS)

mitre:     ## rebuild data/mitre_subset.json from the pinned ATT&CK release
> uv run python scripts/build_mitre_subset.py

lab-up:    ## start the Docker lab (builds the images the first time)
> $(DOCKER) compose $(LAB_ENV) -f lab/docker-compose.yml up -d --build

lab-down:  ## stop the Docker lab
> $(DOCKER) compose $(LAB_ENV) -f lab/docker-compose.yml down

lab-check: ## check lab resources, connectivity, Wazuh port isolation and alert ingestion
> scripts/lab_check.sh

block-test: ## verify the Wazuh API blocks the lab attacker and unblocks it after 60s
> uv run $(LAB_ENV) --no-project -- scripts/manual_block_test.sh

executor-test: ## verify the executor blocks the lab attacker for 1 minute using Wazuh's timer
> uv run $(LAB_ENV) python -m scripts.executor_live_test

ATTACKS := sqli ffuf hydra benign ambiguous
.PHONY: $(addprefix attack-,$(ATTACKS))

# make attack-<name> runs attacks/run_<name>.sh (see attacks/README.md).
# Use DOCKER="sudo docker" if your user is not in the docker group.
$(addprefix attack-,$(ATTACKS)): attack-%:
> attacks/run_$*.sh
