CC = gcc
CFLAGS = -Wall -Wextra -O2
TARGETS = nidman traffic_monitor traffic_monitor_enhanced

all: $(TARGETS)

nidman: nidman.c
	$(CC) $(CFLAGS) -o nidman nidman.c

traffic_monitor: traffic_monitor.c
	$(CC) $(CFLAGS) -o traffic_monitor traffic_monitor.c

traffic_monitor_enhanced: traffic_monitor_enhanced.c
	$(CC) $(CFLAGS) -o traffic_monitor_enhanced traffic_monitor_enhanced.c

clean:
	rm -f $(TARGETS) traffic_*.log

install: $(TARGETS)
	sudo cp $(TARGETS) /usr/local/bin/

.PHONY: all clean install
