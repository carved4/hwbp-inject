package loader

import (
	"fmt"
	"unsafe"

	wc "github.com/carved4/go-wincall"
)

// MappedPE holds info about a manually mapped pe
type MappedPE struct {
	BaseAddress uintptr
	ImageSize   uint32
	EntryPoint  uintptr
}

// LoadPEFromBytes manually maps a pe from bytes into memory
// returns the base address and image size for use with hwbp injection
func LoadPEFromBytes(peBytes []byte) (*MappedPE, error) {
	fmt.Println("[*] starting in-memory pe loader...")

	if len(peBytes) < 64 {
		return nil, fmt.Errorf("[-] pe bytes too small")
	}

	// validate dos header
	dosHeader := (*[64]byte)(unsafe.Pointer(&peBytes[0]))
	if dosHeader[0] != 'M' || dosHeader[1] != 'Z' {
		return nil, fmt.Errorf("[-] invalid dos header (no mz signature)")
	}
	fmt.Println("[+] dos header valid")

	// get pe header offset
	peOffset := *(*uint32)(unsafe.Pointer(&peBytes[60]))
	fmt.Printf("[+] pe header offset: 0x%x\n", peOffset)

	if int(peOffset)+0x18 > len(peBytes) {
		return nil, fmt.Errorf("[-] invalid pe offset")
	}

	// parse optional header
	peHeaderAddr := uintptr(unsafe.Pointer(&peBytes[peOffset]))
	optHeaderAddr := peHeaderAddr + 0x18

	// check pe signature
	peSignature := *(*uint32)(unsafe.Pointer(peHeaderAddr))
	if peSignature != 0x4550 {
		return nil, fmt.Errorf("[-] invalid pe signature: 0x%x", peSignature)
	}
	fmt.Println("[+] pe signature valid")

	// get image info
	sizeOfImage := *(*uint32)(unsafe.Pointer(optHeaderAddr + 0x38))
	sizeOfHeaders := *(*uint32)(unsafe.Pointer(optHeaderAddr + 0x3C))
	fmt.Printf("[+] size of image: 0x%x\n", sizeOfImage)
	fmt.Printf("[+] size of headers: 0x%x\n", sizeOfHeaders)

	// allocate memory for the image
	ntAlloc := wc.GetSyscall(wc.GetHash("NtAllocateVirtualMemory"))
	currProc, _, _ := wc.Call("kernel32.dll", "GetCurrentProcess")

	var baseAddr uintptr
	var regionSize uintptr = uintptr(sizeOfImage)

	ret, _ := wc.IndirectSyscall(
		ntAlloc.SSN,
		ntAlloc.Address,
		currProc,
		uintptr(unsafe.Pointer(&baseAddr)),
		0,
		uintptr(unsafe.Pointer(&regionSize)),
		0x00001000|0x00002000,
		0x04,
	)
	if ret != 0 {
		return nil, fmt.Errorf("[-] ntallocatevirtualmemory failed: 0x%x", ret)
	}
	fmt.Printf("[+] allocated memory at: 0x%x\n", baseAddr)

	// copy headers
	dstSlice := unsafe.Slice((*byte)(unsafe.Pointer(baseAddr)), sizeOfHeaders)
	srcSlice := unsafe.Slice((*byte)(unsafe.Pointer(&peBytes[0])), sizeOfHeaders)
	copy(dstSlice, srcSlice)
	fmt.Println("[+] pe headers copied")

	// copy sections
	peOffset = *(*uint32)(unsafe.Pointer(&peBytes[60]))
	peHeaderAddr = uintptr(unsafe.Pointer(&peBytes[peOffset]))
	numSections := *(*uint16)(unsafe.Pointer(peHeaderAddr + 0x06))
	sizeOfOptHeader := *(*uint16)(unsafe.Pointer(peHeaderAddr + 0x14))
	fmt.Printf("[+] number of sections: %d\n", numSections)

	for i := uint16(0); i < numSections; i++ {
		sectionFileHeader := uintptr(unsafe.Pointer(&peBytes[0])) + uintptr(peOffset) + 0x18 + uintptr(sizeOfOptHeader) + uintptr(i*40)

		// read section name
		sectionName := make([]byte, 8)
		for j := 0; j < 8; j++ {
			sectionName[j] = *(*byte)(unsafe.Pointer(sectionFileHeader + uintptr(j)))
		}

		virtualAddress := *(*uint32)(unsafe.Pointer(sectionFileHeader + 0x0C))
		sizeOfRawData := *(*uint32)(unsafe.Pointer(sectionFileHeader + 0x10))
		pointerToRawData := *(*uint32)(unsafe.Pointer(sectionFileHeader + 0x14))

		if sizeOfRawData == 0 {
			fmt.Printf("[*] section %s: skipping (no raw data)\n", string(sectionName))
			continue
		}

		dest := baseAddr + uintptr(virtualAddress)
		src := uintptr(unsafe.Pointer(&peBytes[pointerToRawData]))
		dstSlice := unsafe.Slice((*byte)(unsafe.Pointer(dest)), sizeOfRawData)
		srcSlice := unsafe.Slice((*byte)(unsafe.Pointer(src)), sizeOfRawData)
		copy(dstSlice, srcSlice)

		fmt.Printf("[+] section %s: copied 0x%x bytes to 0x%x\n", string(sectionName), sizeOfRawData, dest)
	}

	// process relocations
	fmt.Println("[*] processing relocations...")
	peHeaderAddrInMem := baseAddr + uintptr(peOffset)
	optHeaderAddrInMem := peHeaderAddrInMem + 0x18
	imageBase := uintptr(*(*uint64)(unsafe.Pointer(optHeaderAddrInMem + 0x18)))
	delta := int64(baseAddr) - int64(imageBase)
	fmt.Printf("[+] preferred image base: 0x%x\n", imageBase)
	fmt.Printf("[+] actual base: 0x%x\n", baseAddr)
	fmt.Printf("[+] delta: 0x%x\n", delta)

	peOffset = *(*uint32)(unsafe.Pointer(baseAddr + 60))
	peHeaderAddr = baseAddr + uintptr(peOffset)
	optHeaderAddr = peHeaderAddr + 0x18
	relocDirRVA := *(*uint32)(unsafe.Pointer(optHeaderAddr + 0x70 + (5 * 8)))
	relocDirSize := *(*uint32)(unsafe.Pointer(optHeaderAddr + 0x70 + (5 * 8) + 4))

	if relocDirRVA == 0 || relocDirSize == 0 {
		fmt.Println("[+] no relocations needed")
	} else {
		relocCount := 0
		relocDir := baseAddr + uintptr(relocDirRVA)
		relocEnd := relocDir + uintptr(relocDirSize)

		for relocDir < relocEnd {
			pageRVA := *(*uint32)(unsafe.Pointer(relocDir))
			blockSize := *(*uint32)(unsafe.Pointer(relocDir + 4))

			if blockSize == 0 || blockSize < 8 {
				break
			}

			entryCount := (blockSize - 8) / 2
			entries := relocDir + 8

			for i := uint32(0); i < entryCount; i++ {
				entry := *(*uint16)(unsafe.Pointer(entries + uintptr(i*2)))
				relocType := entry >> 12
				offset := entry & 0xFFF

				if relocType == 0 {
					continue
				}

				patchAddr := baseAddr + uintptr(pageRVA) + uintptr(offset)

				if relocType == 10 {
					oldValue := *(*uint64)(unsafe.Pointer(patchAddr))
					newValue := uint64(int64(oldValue) + delta)
					*(*uint64)(unsafe.Pointer(patchAddr)) = newValue
					relocCount++
				} else if relocType == 3 {
					oldValue := *(*uint32)(unsafe.Pointer(patchAddr))
					newValue := uint32(int32(oldValue) + int32(delta))
					*(*uint32)(unsafe.Pointer(patchAddr)) = newValue
					relocCount++
				}
			}
			relocDir += uintptr(blockSize)
		}
		fmt.Printf("[+] applied %d relocations\n", relocCount)
	}

	// resolve imports
	fmt.Println("[*] resolving imports...")
	peOffset = *(*uint32)(unsafe.Pointer(baseAddr + 60))
	peHeaderAddr = baseAddr + uintptr(peOffset)
	optHeaderAddr = peHeaderAddr + 0x18
	importDirRVA := *(*uint32)(unsafe.Pointer(optHeaderAddr + 0x70 + (1 * 8)))

	if importDirRVA == 0 {
		fmt.Println("[+] no imports to resolve")
	} else {
		importDesc := baseAddr + uintptr(importDirRVA)
		dllCount := 0
		funcCount := 0

		for {
			originalFirstThunk := *(*uint32)(unsafe.Pointer(importDesc + 0x00))
			nameRVA := *(*uint32)(unsafe.Pointer(importDesc + 0x0C))
			firstThunk := *(*uint32)(unsafe.Pointer(importDesc + 0x10))

			if nameRVA == 0 {
				break
			}

			dllNameAddr := baseAddr + uintptr(nameRVA)
			length := 0
			for {
				c := *(*byte)(unsafe.Pointer(dllNameAddr + uintptr(length)))
				if c == 0 {
					break
				}
				length++
			}
			dllName := string(unsafe.Slice((*byte)(unsafe.Pointer(dllNameAddr)), length))

			fmt.Printf("[+] loading imports from: %s\n", dllName)
			hModule := wc.LoadLibraryLdr(dllName)
			if hModule == 0 {
				fmt.Printf("[-] failed to load %s\n", dllName)
				importDesc += 20
				continue
			}
			dllCount++

			thunkRVA := originalFirstThunk
			if thunkRVA == 0 {
				thunkRVA = firstThunk
			}

			thunkAddr := baseAddr + uintptr(thunkRVA)
			iatAddr := baseAddr + uintptr(firstThunk)

			for {
				thunkValue := *(*uint64)(unsafe.Pointer(thunkAddr))
				if thunkValue == 0 {
					break
				}

				var funcAddr uintptr
				if (thunkValue & 0x8000000000000000) != 0 {
					ordinal := uint16(thunkValue & 0xFFFF)
					funcAddr, _, _ = wc.Call("kernel32.dll", "GetProcAddress", hModule, uintptr(ordinal))
				} else {
					importByNameAddr := baseAddr + uintptr(thunkValue)
					funcNameAddr := importByNameAddr + 2
					length := 0
					for {
						c := *(*byte)(unsafe.Pointer(funcNameAddr + uintptr(length)))
						if c == 0 {
							break
						}
						length++
					}
					funcName := string(unsafe.Slice((*byte)(unsafe.Pointer(funcNameAddr)), length))
					funcAddr = wc.GetFunctionAddress(hModule, wc.GetHash(funcName))
				}

				if funcAddr == 0 {
					fmt.Printf("[-] failed to resolve import\n")
				} else {
					funcCount++
				}

				*(*uint64)(unsafe.Pointer(iatAddr)) = uint64(funcAddr)
				thunkAddr += 8
				iatAddr += 8
			}
			importDesc += 20
		}
		fmt.Printf("[+] resolved %d functions from %d dlls\n", funcCount, dllCount)
	}

	// set section protections
	fmt.Println("[*] setting section protections...")
	peOffset = *(*uint32)(unsafe.Pointer(baseAddr + 60))
	peHeaderAddr = baseAddr + uintptr(peOffset)
	numSections = *(*uint16)(unsafe.Pointer(peHeaderAddr + 0x06))
	sizeOfOptHeader = *(*uint16)(unsafe.Pointer(peHeaderAddr + 0x14))
	sectionHeaderAddr := peHeaderAddr + 0x18 + uintptr(sizeOfOptHeader)

	for i := uint16(0); i < numSections; i++ {
		sectionHeader := sectionHeaderAddr + uintptr(i*40)

		sectionName := make([]byte, 8)
		for j := 0; j < 8; j++ {
			sectionName[j] = *(*byte)(unsafe.Pointer(sectionHeader + uintptr(j)))
		}

		virtualSize := *(*uint32)(unsafe.Pointer(sectionHeader + 0x08))
		virtualAddress := *(*uint32)(unsafe.Pointer(sectionHeader + 0x0C))
		characteristics := *(*uint32)(unsafe.Pointer(sectionHeader + 0x24))

		if virtualSize == 0 {
			continue
		}

		sectionAddr := baseAddr + uintptr(virtualAddress)
		var protection uint32
		var protName string

		if (characteristics & 0x20000000) != 0 {
			if (characteristics & 0x80000000) != 0 {
				protection = 0x40
				protName = "rwx"
			} else {
				protection = 0x20
				protName = "rx"
			}
		} else {
			if (characteristics & 0x80000000) != 0 {
				protection = 0x04
				protName = "rw"
			} else {
				protection = 0x02
				protName = "r"
			}
		}

		var oldProtect uint32
		ntProt := wc.GetSyscall(wc.GetHash("NtProtectVirtualMemory"))
		currProc, _, _ := wc.Call("kernel32.dll", "GetCurrentProcess")
		var baseAddrPtr uintptr = sectionAddr
		var regionSizeVar uintptr = uintptr(virtualSize)

		ret, _ := wc.IndirectSyscall(
			ntProt.SSN,
			ntProt.Address,
			currProc,
			uintptr(unsafe.Pointer(&baseAddrPtr)),
			uintptr(unsafe.Pointer(&regionSizeVar)),
			uintptr(protection),
			uintptr(unsafe.Pointer(&oldProtect)),
		)

		if ret != 0 {
			fmt.Printf("[-] ntprotectvirtualmemory failed for section %s: 0x%x\n", string(sectionName), ret)
		} else {
			fmt.Printf("[+] section %s: protection set to %s\n", string(sectionName), protName)
		}
	}

	// get entry point
	peOffset = *(*uint32)(unsafe.Pointer(baseAddr + 60))
	peHeaderAddrInMem = baseAddr + uintptr(peOffset)
	optHeaderAddrInMem = peHeaderAddrInMem + 0x18
	entryPointRVA := *(*uint32)(unsafe.Pointer(optHeaderAddrInMem + 0x10))
	entryPoint := baseAddr + uintptr(entryPointRVA)

	fmt.Printf("[+] entry point at: 0x%x\n", entryPoint)
	fmt.Printf("[+] pe loaded at base: 0x%x\n", baseAddr)

	return &MappedPE{
		BaseAddress: baseAddr,
		ImageSize:   sizeOfImage,
		EntryPoint:  entryPoint,
	}, nil
}

// GetExportAddress resolves an export by name from the mapped pe
func (pe *MappedPE) GetExportAddress(funcName string) uintptr {
	return wc.GetFunctionAddress(pe.BaseAddress, wc.GetHash(funcName))
}

// WipeHeaders zeroes out the pe headers
func (pe *MappedPE) WipeHeaders() {
	peOffset := *(*uint32)(unsafe.Pointer(pe.BaseAddress + 60))
	peHeaderAddr := pe.BaseAddress + uintptr(peOffset)
	optHeaderAddr := peHeaderAddr + 0x18
	sizeOfHeaders := *(*uint32)(unsafe.Pointer(optHeaderAddr + 0x3C))

	for i := uintptr(0); i < uintptr(sizeOfHeaders); i++ {
		*(*byte)(unsafe.Pointer(pe.BaseAddress + i)) = 0
	}
}
