#!/bin/bash

# Check if the script is running as root, and if not, re-run with sudo
if [ "$EUID" -ne 0 ]; then
  echo "Script is not running as root. Re-running with sudo..."
  exec sudo bash "$0" "$@"
  exit
fi

# Check if the container name is provided
if [ -z "$1" ]; then
  echo "Usage: $0 <container_name>"
  exit 1
fi

CONTAINER_NAME=$1

# Get the container ID from the container name
CONTAINER_ID=$(docker ps -q -f name=$CONTAINER_NAME)

if [ -z "$CONTAINER_ID" ]; then
  echo "Container with name '$CONTAINER_NAME' not found or not running."
  exit 1
fi

# Inspect the container to get the PID of the container's main process
CONTAINER_PID=$(docker inspect --format '{{.State.Pid}}' $CONTAINER_ID)

if [ -z "$CONTAINER_PID" ]; then
  echo "Failed to get the PID of the container '$CONTAINER_NAME'."
  exit 1
fi

# Check if the PID exists in /proc
if [ ! -d "/proc/$CONTAINER_PID" ]; then
  echo "PID $CONTAINER_PID does not exist in /proc. Is the container running?"
  exit 1
fi

# Check if the namespace files exist
if [ ! -e "/proc/$CONTAINER_PID/ns/pid" ] || [ ! -e "/proc/$CONTAINER_PID/ns/mnt" ]; then
  echo "Namespace files not found for PID $CONTAINER_PID. Is the container using host namespaces?"
  exit 1
fi

# Get the PID namespace ID
PID_NS_ID=$(readlink /proc/$CONTAINER_PID/ns/pid 2>/dev/null | awk -F '[][]' '{print $2}')

# Get the Mount namespace ID
MNT_NS_ID=$(readlink /proc/$CONTAINER_PID/ns/mnt 2>/dev/null | awk -F '[][]' '{print $2}')

# Print the results
echo "Container Name: $CONTAINER_NAME"
echo "Container PID: $CONTAINER_PID"
echo "PID Namespace ID: $PID_NS_ID"
echo "Mount Namespace ID: $MNT_NS_ID"