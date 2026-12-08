# PeachOS Kernel Security

## Project Overview
PeachOS is a bare-bones operating system derived from repository https://github.com/nibblebits/PeachOS/commit/bc0d8a86197686df9b3ec25ce036508fee412221. This repository is an fork of the nibblebits repository to add security features to the design. This repository focuses kernel level access control, with a focus on file / process authorization and principle of least privilege.

## Features
- Process authorization levels
- File access restrictions
- Filesystem permission checks
- 3 basic file permissions (hard coded with examples)
- example of the different file permission locks working with terminal output
- user authority
- user authority demo

## Example
Format of the output for the example goes like 
- User permission
- Process of going to blank (a) allow / deny
- Output of secret.txt (x)
- Output of fopen on regular.txt (y)
- Output of hello.txt (z)
- Space between and switch user permission (then repeat_)
- currently commented out but if set demo int to 0, can see updated file permission
- also have user authority demo if demo int set to 1


## How to Use
first need to download qemu
- sudo apt update
- sudo apt install nasm
- Nasm -v
- sudo apt install qemu-system-x86
- should also install build-essential, bison, flex, libgmp-dev, libmpc-dev, libmpfr-dev, and texinfo
- ./build.sh
- qemu-system-i386 -hda ./bin/os.bin
- make sure to be in root directory while doing these commands

# How to run once installed
- after every change do
  - make clean
  - ./build.sh
  - then run: qemu-system-i386 -hda ./bin/os.bin

