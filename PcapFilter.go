// Copyright (c) 2025 Neil Stephens. All rights reserved.
// Use of this source code is governed by an MIT license that can be
// found in the LICENSE file.

package main

import (
	"compress/gzip"
	"flag"
	"fmt"
	"os"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/packetcap/go-pcap/filter"
	"golang.org/x/net/bpf"
)

var (
	debug bool
	quiet bool
)

func main() {
	outputFile := flag.String("output", "", "Output pcap file")
	bpfFilter := flag.String("filter", "", "Classic Berkeley Packet Filter (cBPF tcpdump/libpcap capture filter) syntax (e.g., 'tcp port 80')")
	program := flag.String("program", "", "Precompiled BPF program file. '-' for stdin (output of 'tcpdump -ddd ...')")
	quietFlag := flag.Bool("quiet", false, "Suppress non-error output")
	debugFlag := flag.Bool("debug", false, "Enable debug output")
	microFlag := flag.Bool("microseconds", false, "Write output pcap with microsecond timestamps (default is nanoseconds)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: pcap-filter -output <output.pcap> {-filter <bpf-filter> | -program <bpf-program-file>} <input.pcap[ng][.gz]> [<input2.pcap[ng][.gz]> ...]\n")
		fmt.Fprintf(os.Stderr, "Example: pcap-filter -output filtered.pcap -filter 'tcp port 443' capture.pcap next_capture.pcap\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	quiet = *quietFlag
	debug = *debugFlag

	if *outputFile == "" || (*bpfFilter == "" && *program == "" || flag.NArg() == 0) {
		flag.Usage()
		os.Exit(1)
	}

	if *bpfFilter != "" && *program != "" {
		fmt.Println("Error: Specify either -filter or -program, not both.")
		os.Exit(1)
	}

	// Open first input file to determine link type
	pcapPacketDataSource, pcapLinkType, err := openPacketDataSource(flag.Args()[0], nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to open packet data source for %s: %s\n", flag.Args()[0], err.Error())
		os.Exit(1)
	}

	inbuiltFilter := bool(*bpfFilter != "")
	if inbuiltFilter && pcapLinkType == layers.LinkTypeLinuxSLL {
		fmt.Println("Warning: Hacking link header for Linux cooked-mode capture. This will break ethernet fields in the BPF filter.")
		fmt.Println("Consider using a precompiled BPF program with -program instead of -filter.")
	}

	// Prepare output pcap writer and BPF VM
	pcapWriter, vm, err := prepToFilter(*outputFile, *bpfFilter, *program, pcapLinkType, *microFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error preparing to filter: %v\n", err)
		os.Exit(1)
	}

	// Process first input file
	if !quiet {
		fmt.Printf("Processing input file: %s\n", flag.Args()[0])
	}
	if err := filterPcap(pcapPacketDataSource, pcapLinkType, pcapWriter, vm, inbuiltFilter); err != nil {
		fmt.Fprintf(os.Stderr, "Error processing file %s: %v\n", flag.Args()[0], err)
	}

	// Process remaining input files
	for _, inputFile := range flag.Args()[1:] {
		pcapPacketDataSource, pcapLinkType, err = openPacketDataSource(inputFile, &pcapLinkType)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to open packet data source for %s: %s\n", inputFile, err.Error())
			continue
		}
		if !quiet {
			fmt.Printf("Processing input file: %s\n", inputFile)
		}
		if err := filterPcap(pcapPacketDataSource, pcapLinkType, pcapWriter, vm, inbuiltFilter); err != nil {
			fmt.Fprintf(os.Stderr, "Error processing file %s: %v\n", inputFile, err)
		}
	}
}

func prepToFilter(outputPath, bpfFilter, program string, pcapLinkType layers.LinkType, micro bool) (*pcapgo.Writer, *bpf.VM, error) {

	// Create output file
	outFile, err := os.Create(outputPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create output file: %w", err)
	}

	// Create pcap writer
	var pcapWriter *pcapgo.Writer
	if micro {
		pcapWriter = pcapgo.NewWriter(outFile)
	} else {
		pcapWriter = pcapgo.NewWriterNanos(outFile)
	}
	if err := pcapWriter.WriteFileHeader(65536, pcapLinkType); err != nil {
		return nil, nil, fmt.Errorf("failed to write pcap header: %w", err)
	}

	// Create BPF VM
	var vm *bpf.VM
	if bpfFilter == "" {
		// Program must be provided
		if program == "-" {
			inFile := os.Stdin
			vm, err = MakeVMfromBPFProgramFile(inFile)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to create BPF VM from stdin: %w", err)
			}
		} else {
			inFile, err := os.Open(program)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to open BPF program file: %w", err)
			}
			vm, err = MakeVMfromBPFProgramFile(inFile)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to create BPF VM from program file: %w", err)
			}
		}
	} else {
		// Create VM from BPF filter string
		vm, err = MakeVMfromBPF(bpfFilter, pcapLinkType)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to compile BPF filter: %w", err)
		}
	}
	return pcapWriter, vm, nil
}

func filterPcap(pcapPacketDataSource gopacket.PacketDataSource, pcapLinkType layers.LinkType, pcapWriter *pcapgo.Writer, vm *bpf.VM, inbuiltFilter bool) error {
	// Stream packets and filter
	packetCount := 0
	matchedCount := 0
	packetSource := gopacket.NewPacketSource(pcapPacketDataSource, pcapLinkType)

	// Workaround for Linux cooked-mode captures using the inbuilt BPF filter compiler (which assumes Ethernet headers)
	cookedOffset := 0
	if inbuiltFilter && pcapLinkType == layers.LinkTypeLinuxSLL {
		cookedOffset = 2 //Offset for protocol field in cooked header
	}

	for packet := range packetSource.Packets() {
		packetCount++

		// Apply BPF filter
		result, err := vm.Run(packet.Data()[cookedOffset:])
		if err != nil {
			return fmt.Errorf("failed to apply BPF filter: %w", err)
		}

		if result > 0 {
			matchedCount++

			// Write matching packet to output
			if err := pcapWriter.WritePacket(packet.Metadata().CaptureInfo, packet.Data()); err != nil {
				return fmt.Errorf("failed to write packet: %w", err)
			}
		}
	}

	if !quiet {
		fmt.Printf("Total: %d packets processed, %d matched\n", packetCount, matchedCount)
	}
	return nil
}

func openPacketDataSource(inputPath string, expectedLinkType *layers.LinkType) (gopacket.PacketDataSource, layers.LinkType, error) {
	// Open input file
	inFile, err := os.Open(inputPath)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to open input file: %w", err)
	}

	//Try plain pcap first (handles uncompressed and gzip compressed)
	var pcapPacketDataSource gopacket.PacketDataSource
	var pcapLinkType layers.LinkType
	pcapReader, err := pcapgo.NewReader(inFile)
	if err != nil {
		//Not plain pcap, try pcapng next
		inFile.Seek(0, 0) //reset file pointer
		pcapngReader, err2 := pcapgo.NewNgReader(inFile, pcapgo.DefaultNgReaderOptions)
		if err2 != nil {
			//Neither pcap nor pcapng, assume gzip compressed pcapng next
			inFile.Seek(0, 0) //reset file pointer
			gzReader, err3 := gzip.NewReader(inFile)
			if err3 != nil {
				return nil, 0, fmt.Errorf("failed to create pcap/pcapng/gz reader: %w", err3)
			}
			pcapngReader, err4 := pcapgo.NewNgReader(gzReader, pcapgo.DefaultNgReaderOptions)
			if err4 != nil {
				return nil, 0, fmt.Errorf("failed to create pcap/pcapng/gz reader: %w", err4)
			}
			pcapPacketDataSource = pcapngReader
			pcapLinkType = pcapngReader.LinkType()
		} else {
			pcapPacketDataSource = pcapngReader
			pcapLinkType = pcapngReader.LinkType()
		}
	} else {
		pcapPacketDataSource = pcapReader
		pcapLinkType = pcapReader.LinkType()
	}

	if expectedLinkType != nil && pcapLinkType != *expectedLinkType {
		return nil, 0, fmt.Errorf("input link type mismatch (%s vs %s)", expectedLinkType.String(), pcapLinkType.String())
	}

	return pcapPacketDataSource, pcapLinkType, nil
}

func MakeVMfromBPF(bpfFilter string, linkType layers.LinkType) (*bpf.VM, error) {

	// Print a warning if link type is not Ethernet
	if linkType != layers.LinkTypeEthernet {
		fmt.Fprintf(os.Stderr, "Warning: Link type is %s, expected Ethernet. BPF filter may not work as expected.\n", linkType.String())
	}

	// Compile BPF filter
	expr := filter.NewExpression(bpfFilter)
	compiledFilter := expr.Compile()
	if compiledFilter == nil {
		return nil, fmt.Errorf("failed to compile BPF filter: %s", bpfFilter)
	}
	bpfInstructions, err := compiledFilter.Compile()
	if err != nil {
		return nil, fmt.Errorf("failed to compile BPF instructions: %w", err)
	}

	printInstructions(bpfInstructions)

	vm, err := bpf.NewVM(bpfInstructions)
	if err != nil {
		return nil, fmt.Errorf("failed to create BPF VM: %w", err)
	}

	return vm, nil
}

func MakeVMfromBPFProgramFile(inFile *os.File) (*bpf.VM, error) {
	// Read BPF program from file
	// first line is number of instructions
	var instructionCount int
	_, err := fmt.Fscanf(inFile, "%d\n", &instructionCount)
	if err != nil {
		return nil, fmt.Errorf("failed to read instruction count from program file: %w", err)
	}
	var bpfInstructions []bpf.Instruction
	for {
		var raw bpf.RawInstruction
		_, err := fmt.Fscanf(inFile, "%d %d %d %d\n", &raw.Op, &raw.Jt, &raw.Jf, &raw.K)
		if err != nil {
			break
		}
		bpfInstructions = append(bpfInstructions, raw.Disassemble())
	}

	printInstructions(bpfInstructions)

	// Create BPF VM
	vm, err := bpf.NewVM(bpfInstructions)
	if err != nil {
		return nil, fmt.Errorf("failed to create BPF VM from program file: %w", err)
	}

	return vm, nil
}

func printInstructions(instructions []bpf.Instruction) {
	if !debug {
		return
	}
	//print the assembler for debugging
	fmt.Println("BPF Assembler:")
	for i, inst := range instructions {
		fmt.Printf("(%03d) %+v\n", i, inst)
	}
	fmt.Println()
	//print the raw code for debugging
	rawInstructions, err := bpf.Assemble(instructions)
	if err == nil {
		fmt.Println("BPF raw decimal instructions (preceded by count):")
		fmt.Printf("%d\n", len(rawInstructions))
		for _, inst := range rawInstructions {
			fmt.Printf("%d %d %d %d\n", inst.Op, inst.Jt, inst.Jf, inst.K)
		}
	} else {
		fmt.Printf("Failed to assemble BPF instructions to raw: %v\n", err)
	}
	fmt.Println()
}
