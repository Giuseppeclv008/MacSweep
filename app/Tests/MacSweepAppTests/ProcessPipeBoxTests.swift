import Foundation
import Testing

@testable import MacSweepKit

@Suite("ProcessPipeBoxTests")
struct ProcessPipeBoxTests {
    @Test("keeps stdout and stderr apart when written from different queues")
    func storesBothStreams() {
        let box = ProcessPipeBox()
        #expect(box.stdout.isEmpty)
        #expect(box.stderr.isEmpty)

        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) { box.setStdout(Data("out".utf8)) }
        DispatchQueue.global().async(group: group) { box.setStderr(Data("err".utf8)) }
        group.wait()

        #expect(box.stdout == Data("out".utf8))
        #expect(box.stderr == Data("err".utf8))
    }
}
