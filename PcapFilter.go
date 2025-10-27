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

func main() {
	inputFile := flag.String("input", "", "Input pcap.gz file")
	outputFile := flag.String("output", "", "Output pcap file")
	bpfFilter := flag.String("filter", "", "Berkeley Packet Filter (e.g., 'tcp port 80')")
	flag.Parse()

	if *inputFile == "" || *outputFile == "" || *bpfFilter == "" {
		fmt.Println("Usage: pcap-filter -input <input.pcap[ng][.gz]> -output <output.pcap> -filter <bpf-filter>")
		fmt.Println("Example: pcap-filter -input capture.pcap.gz -output filtered.pcap -filter 'tcp port 443'")
		flag.PrintDefaults()
		os.Exit(1)
	}

	if err := filterPcap(*inputFile, *outputFile, *bpfFilter); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Filtering complete!")
}

func filterPcap(inputPath, outputPath, bpfFilter string) error {
	// Open input file
	inFile, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("failed to open input file: %w", err)
	}
	defer inFile.Close()

	// Open pcap reader
	pcapPacketDataSource, pcapLinkType, err := openPacketDataSource(inFile)
	if err != nil {
		return fmt.Errorf("failed to open packet data source: %w", err)
	}

	// Compile BPF filter
	vm, err := MakeVMfromBPF(bpfFilter, pcapLinkType)
	if err != nil {
		return fmt.Errorf("failed to compile BPF filter: %w", err)
	}

	// Create output file
	outFile, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer outFile.Close()

	// Create pcap writer
	pcapWriter := pcapgo.NewWriter(outFile)
	if err := pcapWriter.WriteFileHeader(65536, pcapLinkType); err != nil {
		return fmt.Errorf("failed to write pcap header: %w", err)
	}

	// Stream packets and filter
	packetCount := 0
	matchedCount := 0
	packetSource := gopacket.NewPacketSource(pcapPacketDataSource, pcapLinkType)

	cookedOffset := 0
	if pcapLinkType == layers.LinkTypeLinuxSLL {
		fmt.Println("Warning: Hacking link header for Linux cooked-mode capture. This will break ethernet fields in the BPF filter.")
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

	fmt.Printf("Total: %d packets processed, %d matched\n", packetCount, matchedCount)
	return nil
}

func openPacketDataSource(inFile *os.File) (gopacket.PacketDataSource, layers.LinkType, error) {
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
			defer gzReader.Close()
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
	return pcapPacketDataSource, pcapLinkType, nil
}

func MakeVMfromBPF(bpfFilter string, linkType layers.LinkType) (*bpf.VM, error) {

	// Print a warning if link type is not Ethernet
	if linkType != layers.LinkTypeEthernet {
		fmt.Printf("Warning: Link type is %s, expected Ethernet. BPF filter may not work as expected.\n", linkType.String())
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

	//if linkType == layers.LinkTypeLinuxSLL { //Encapsulation type: Linux cooked-mode capture v1
	//	fmt.Println("Warning: Adjusting BPF instructions for Linux cooked-mode capture")
	//	cookedInstruction, err := bpfInstructions[0].Assemble()
	//	if err != nil {
	//		return nil, fmt.Errorf("failed to assemble BPF instruction: %w", err)
	//	}
	//	//print the original instruction for debugging
	//	fmt.Printf("Op: %d, Jt: %d, Jf: %d, K: %d\n", cookedInstruction.Op, cookedInstruction.Jt, cookedInstruction.Jf, cookedInstruction.K)
	//	cookedInstruction.K = 14 //Offset for protocol field in cooked header
	//	bpfInstructions[0] = cookedInstruction.Disassemble()
	//}

	//print the compiled instructions for debugging
	fmt.Println("Compiled BPF Instructions:")
	for i, inst := range bpfInstructions {
		fmt.Printf("%d: %+v\n", i, inst)
	}

	vm, err := bpf.NewVM(bpfInstructions)
	if err != nil {
		return nil, fmt.Errorf("failed to create BPF VM: %w", err)
	}

	return vm, nil
}
