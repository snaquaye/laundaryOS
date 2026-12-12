TEST_DATABASE_URL ?= postgres://laundryos:laundryos@localhost:5432/laundryos_test?sslmode=disable

.PHONY: build run test test-integration lint migrate up down openapi-lint

build:
	go build -o bin/laundryos-api ./cmd/laundryos-api

run:
	go run ./cmd/laundryos-api

migrate:
	go run ./cmd/laundryos-api migrate

test:
	go test ./...

# Runs the PostgreSQL-backed tests too (LiteORM verification, HTTP flows).
test-integration:
	LAUNDRYOS_TEST_DATABASE_URL="$(TEST_DATABASE_URL)" go test -count=1 -p 1 ./...

lint:
	gofmt -l . | (! grep .) && go vet ./...

openapi-lint:
	npx -y @redocly/cli@latest lint api/openapi.yaml

up:
	docker compose up --build -d

down:
	docker compose down
