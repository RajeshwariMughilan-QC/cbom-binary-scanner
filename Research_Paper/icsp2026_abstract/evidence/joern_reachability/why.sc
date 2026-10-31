@main def exec(inputPath: String) = {
  importCode.ghidra(inputPath)
  val m = cpg.method.fullNameExact("crypto/ecdsa.signFIPSgo.shape.*crypto/internal/fips140/nistec.P256Point").l
  println(s"WHY found=${m.size}")
  m.call.filterNot(_.name.startsWith("<operator>")).l.foreach(c => println(s"WHY call code='${c.code}' name='${c.name}' callee=${c.callee.fullName.l}"))
  println("WHY calls named like a register: " + cpg.call.name("(?i)R[A-Z0-9]+|.*ptr.*").size)
  println("WHY sample: " + cpg.call.filterNot(_.name.startsWith("<operator>")).name.groupCount.toList.sortBy(-_._2).take(5))
  println("WHY ghidra fips ecdsa.Sign exists: " + cpg.method.fullName(".*fips140/ecdsa.Sign.*").fullName.l.take(5))
}
