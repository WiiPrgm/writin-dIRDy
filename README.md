# writin-dIRDy
This is a homebrew exploit for the Wii Dev Kit menu (known internally as Boot-IRD). Writin Dirdy exploits a bug in the restore function of the Boot-IRD menu.

It's best to use a normal (<2GB) SD card for this. Later menu versions support SDHC, but earlier menus can't read SDHC cards and the exploit will not work with them.

Every folder contains 2-3 thing:
1. writin dirdy python script
2. A small elf I used during testing
3. (sometimes) savezelda loader.bin

Each folder's contents are known to generate an exploit that works on an NDEV running the stated menu version. Can be used for validating and debugging if needed.

Savezelda loader.bin is only included if the exploit requires it. Some versions of Writin Dirdy needed the savezelda loader due to changes in how things gets shuffled around in ram.

Place the python script for your menu version, the savezelda loader.bin, and your homebrew elf in a folder. Check the python script for your version of the exploit for proper command syntax. A 128mb SD card image will be created.

Place the SD card in your dev console, navigate to the Save Data screen and attempt to restore the data for the save of your choice. Exploit will launch the executable baked into the SD card image.

See file 'exploit details' for info on how this works. AI wrote the explanation.

Note: THIS PROJECT WAS MADE POSSIBLE BY AI. Sorry.

If you need an exploit for a specific menu version, please open a ticket. Porting to different menu versions takes many hours of work (even with AI), but I will do my best to get a version that works for you.
