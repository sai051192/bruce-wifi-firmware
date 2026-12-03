#!/bin/bash
# Finish the two residual firmware items in one pass — RUN WHEN THE BRUCE IS ON THE MAC'S USB.
# 1) flashes the staged build (residual-reboot fix, already compiled into firmware.bin),
# 2) runs the 15-cycle reboot-counter to see if the sniffer/handshake reboot rate dropped,
# 3) runs the full on-device unittest suite,
# 4) prints the JTAG-over-USB command to capture the AP/mac-wedge backtrace.
set -u
PORT=/dev/cu.usbmodem1101
PENV=/Users/saikarthik/bruce-wifi/.penv
FW=/Users/saikarthik/bruce-wifi/bruce-wifi-firmware
PIOPY=/Users/saikarthik/.platformio/penv
BOOTAPP0=$HOME/.platformio/packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin
B=$FW/.pio/build/lilygo-t-embed-cc1101

[ -e "$PORT" ] || { echo "ERROR: $PORT not found — plug the Bruce into the Mac's USB first."; exit 1; }

echo "== 1. flashing staged build (usb-reset; default DTR/RTS reset wedges HWCDC) =="
"$PIOPY/bin/esptool" --chip esp32s3 --port "$PORT" --baud 460800 --before usb-reset --after hard-reset \
  write-flash -z --flash-mode dio --flash-freq 80m --flash-size detect \
  0x0000 "$B/bootloader.bin" 0x8000 "$B/partitions.bin" 0xe000 "$BOOTAPP0" 0x10000 "$B/firmware.bin" || exit 1

echo "== 2. waiting for re-enumeration =="; for i in $(seq 1 20); do [ -e "$PORT" ] && break; sleep 1; done; sleep 3

echo "== 3. reboot-counter (staged fix verification) =="
"$PENV/bin/python" "$FW/tools/verify_fixes.py"

echo "== 4. full on-device unittest suite =="
( cd "$FW/tools" && "$PENV/bin/python" -m unittest -v test_firmware_ondevice )

echo "== 5. AP/mac-wedge backtrace via JTAG-over-USB (manual) =="
cat <<'TXT'
To catch the wedge/panic backtrace without a UART adapter (ESP32-S3 built-in USB-JTAG):
  openocd -f board/esp32s3-builtin.cfg &
  xtensa-esp32s3-elf-gdb .pio/build/lilygo-t-embed-cc1101/firmware.elf \
    -ex 'target remote :3333' -ex 'break esp_panic_handler' -ex continue
Then reproduce the wedge (rapid: wifi ap "x" "yyyyyyyy"; wifi mac random; wifi ap ...; over serial) and read
the backtrace at the breakpoint. Confirms the diagnosed ap/mac race (they bypass radioPrepareForOp).
TXT
echo "DONE."
