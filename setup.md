# Setup Guide

This guide will help you get VulnDB up and running on your local machine or server.

## Prerequisites

- **Python 3.9+**
- **PostgreSQL** (Recommended) or any SQLAlchemy-compatible database.
- **Docker & Docker Compose** (Optional, for easy deployment)

## Local Installation

1.  **Clone the repository:**
    ```bash
    git clone <repository-url>
    cd VulnDB
    ```

2.  **Install dependencies:**
    ```bash
    pip install -r app/requirements.txt
    ```

3.  **Configure Environment Variables:**
    Create a `.env` file in the `app` directory or set the following environment variables:
    ```bash
    DATABASE_URL=postgresql://user:password@localhost:5432/vulndb
    SECRET_KEY=your-secret-key
    ```

4.  **Initialize the Database:**
    Run the migrations to create the schema:
    ```bash
    cd app
    alembic upgrade head
    ```

5.  **Seed the Database:**
    Populate the database with the vulnerability encyclopedia data:
    ```bash
    python -m vulndb.seed.seeder
    ```

6.  **Run the Application:**
    ```bash
    python run.py
    ```
    The API will be available at `http://localhost:8000`.

## Docker Deployment

The easiest way to run VulnDB is using Docker Compose:

1.  **Build and start the containers:**
    ```bash
    docker-compose up --build
    ```
    This will start a PostgreSQL instance and the VulnDB application. The seeder runs automatically on startup if the database is empty.

2.  **Access the API:**
    The application will be accessible at `http://localhost:8000`.
