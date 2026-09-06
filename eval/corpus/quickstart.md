# Running the reporting service locally

Copy the example environment file and start the database:

    cp .env.example .env
    docker compose up -d postgres

The default development connection string is:

    DATABASE_URL=postgres://user:password@localhost:5432/reporting_dev

Replace `password` with your own before deploying anywhere.
