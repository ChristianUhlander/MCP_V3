#!/bin/bash
# PostgreSQL Setup Script for MCP-Kali-Server
# Run this to set up the database

set -e

echo "========================================"
echo "  MCP-Kali-Server PostgreSQL Setup"
echo "========================================"
echo ""

# Default values
DB_NAME="${POSTGRES_DB:-kali_mcp}"
DB_USER="${POSTGRES_USER:-kali}"
DB_PASS="${POSTGRES_PASSWORD:-kali}"
DB_HOST="${POSTGRES_HOST:-localhost}"
DB_PORT="${POSTGRES_PORT:-5432}"

# Check if running with Docker or native PostgreSQL
USE_DOCKER=false

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  --docker       Use Docker to run PostgreSQL"
    echo "  --native       Use native PostgreSQL installation"
    echo "  --help         Show this help message"
    echo ""
    echo "Environment variables:"
    echo "  POSTGRES_DB       Database name (default: kali_mcp)"
    echo "  POSTGRES_USER     Database user (default: kali)"
    echo "  POSTGRES_PASSWORD Database password (default: kali)"
    echo "  POSTGRES_HOST     Database host (default: localhost)"
    echo "  POSTGRES_PORT     Database port (default: 5432)"
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --docker)
            USE_DOCKER=true
            shift
            ;;
        --native)
            USE_DOCKER=false
            shift
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

# ==================== DOCKER SETUP ====================
if [ "$USE_DOCKER" = true ]; then
    echo "[1/4] Setting up PostgreSQL with Docker..."
    
    # Check if Docker is installed
    if ! command -v docker &> /dev/null; then
        echo "❌ Docker is not installed. Please install Docker first."
        echo "   Run: sudo apt install docker.io"
        exit 1
    fi
    
    # Check if container already exists
    if docker ps -a --format '{{.Names}}' | grep -q "^kali-postgres$"; then
        echo "   Container 'kali-postgres' already exists."
        
        # Check if running
        if docker ps --format '{{.Names}}' | grep -q "^kali-postgres$"; then
            echo "   ✅ Container is running"
        else
            echo "   Starting container..."
            docker start kali-postgres
        fi
    else
        echo "   Creating new PostgreSQL container..."
        docker run -d \
            --name kali-postgres \
            -e POSTGRES_DB=$DB_NAME \
            -e POSTGRES_USER=$DB_USER \
            -e POSTGRES_PASSWORD=$DB_PASS \
            -p $DB_PORT:5432 \
            -v kali_postgres_data:/var/lib/postgresql/data \
            postgres:15-alpine
        
        echo "   Waiting for PostgreSQL to start..."
        sleep 5
    fi
    
    DB_HOST="localhost"
    
# ==================== NATIVE SETUP ====================
else
    echo "[1/4] Setting up native PostgreSQL..."
    
    # Check if PostgreSQL is installed
    if ! command -v psql &> /dev/null; then
        echo "   Installing PostgreSQL..."
        sudo apt update
        sudo apt install -y postgresql postgresql-contrib
    fi
    
    # Start PostgreSQL service
    echo "   Starting PostgreSQL service..."
    sudo systemctl start postgresql
    sudo systemctl enable postgresql
    
    # Create user and database
    echo "   Creating database and user..."
    sudo -u postgres psql -c "CREATE USER $DB_USER WITH PASSWORD '$DB_PASS';" 2>/dev/null || true
    sudo -u postgres psql -c "CREATE DATABASE $DB_NAME OWNER $DB_USER;" 2>/dev/null || true
    sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE $DB_NAME TO $DB_USER;" 2>/dev/null || true
fi

# ==================== INSTALL PYTHON DEPENDENCIES ====================
echo ""
echo "[2/4] Installing Python dependencies..."
pip install psycopg2-binary --break-system-packages 2>/dev/null || pip install psycopg2-binary

# ==================== CREATE .env FILE ====================
echo ""
echo "[3/4] Creating environment file..."

ENV_FILE="$(dirname "$0")/.env"
cat > "$ENV_FILE" << EOF
# PostgreSQL Configuration
POSTGRES_HOST=$DB_HOST
POSTGRES_PORT=$DB_PORT
POSTGRES_DB=$DB_NAME
POSTGRES_USER=$DB_USER
POSTGRES_PASSWORD=$DB_PASS
EOF

echo "   Created: $ENV_FILE"

# ==================== TEST CONNECTION ====================
echo ""
echo "[4/4] Testing database connection..."

python3 << EOF
import os
os.environ['POSTGRES_HOST'] = '$DB_HOST'
os.environ['POSTGRES_PORT'] = '$DB_PORT'
os.environ['POSTGRES_DB'] = '$DB_NAME'
os.environ['POSTGRES_USER'] = '$DB_USER'
os.environ['POSTGRES_PASSWORD'] = '$DB_PASS'

try:
    from database import init_db, get_stats
    if init_db():
        print("   ✅ Database connection successful!")
        stats = get_stats()
        print(f"   Tables created. Current stats: {stats}")
    else:
        print("   ❌ Database initialization failed")
        exit(1)
except Exception as e:
    print(f"   ❌ Error: {e}")
    exit(1)
EOF

echo ""
echo "========================================"
echo "  Setup Complete!"
echo "========================================"
echo ""
echo "Database Configuration:"
echo "  Host: $DB_HOST"
echo "  Port: $DB_PORT"
echo "  Database: $DB_NAME"
echo "  User: $DB_USER"
echo ""
echo "To start the server with database support:"
echo "  source .env && python3 kali_server_v4.py --port 5000"
echo ""
echo "To connect with psql:"
if [ "$USE_DOCKER" = true ]; then
    echo "  docker exec -it kali-postgres psql -U $DB_USER -d $DB_NAME"
else
    echo "  psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME"
fi
