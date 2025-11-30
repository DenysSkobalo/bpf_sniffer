TARGET = bpf_sniffer
SRC = main.c
CC = clang
CFLAGS = -Wall -Wextra -O2
LDFLAGS =

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LDFLAGS)

clean:
	rm -f $(TARGET)
