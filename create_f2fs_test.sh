#!/bin/bash

IMAGE_NAME="f2fs_test.img"
MOUNT_DIR="./f2fs_mount"
FILE_NAME="secret_data.txt"
SECRET_CONTENT="SECRET_DATA_2026 - This data should be recoverable by the algorithm."

echo "Creating 100MB image..."
dd if=/dev/zero of=$IMAGE_NAME bs=1M count=100

echo "Formatting image with F2FS..."
mkfs.f2fs -f -l "forensic_test" $IMAGE_NAME

mkdir -p $MOUNT_DIR

sudo mount -o loop $IMAGE_NAME $MOUNT_DIR

echo "Writing file to F2FS..."
echo "$SECRET_CONTENT" | sudo tee $MOUNT_DIR/$FILE_NAME > /dev/null
sync

echo "File created"
cat $MOUNT_DIR/$FILE_NAME

echo "Deleting file..."
sudo rm $MOUNT_DIR/$FILE_NAME
sync

sudo umount $MOUNT_DIR
rmdir $MOUNT_DIR

echo ""
echo "Done"
