# @TEST-DOC: With PacketAnalyzer::AUTO, checksum validation is disabled once checksum offloading is detected.
#
# Packets 1, 3, 4, 7, 8, and 10 in this trace have bad TCP checksums.
#
# Detection after 5 packets: only the first three bad checksums are reported,
# without a warning.
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT >out-auto
# @TEST-EXEC: btest-diff out-auto
#
# No detection: AUTO keeps reporting like REPORT.
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT ChecksumOffloading::bad_checksum_threshold=0.7 >out-auto-no-detection
# @TEST-EXEC: btest-diff out-auto-no-detection
#
# REPORT is not changed by detection.
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT PacketAnalyzer::checksum_validation=PacketAnalyzer::REPORT >out-report
# @TEST-EXEC: btest-diff out-report

@load base/misc/find-checksum-offloading

redef PacketAnalyzer::checksum_validation = PacketAnalyzer::AUTO;
redef ChecksumOffloading::check_interval = 1usec;
redef ChecksumOffloading::min_packets = 5;

event reporter_warning(t: time, msg: string, location: string)
	{
	print fmt("warning after %d packets: %s", get_net_stats()$pkts_recvd, msg);
	}

event conn_weird(name: string, c: connection, addl: string)
	{
	print fmt("%s after %d packets", name, get_net_stats()$pkts_recvd);
	}

event connection_state_remove(c: connection)
	{
	print c$history;
	}
