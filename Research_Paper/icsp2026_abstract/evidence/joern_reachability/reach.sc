// Reachability on Joern's ghidra2cpg graph: methods reached from main.main (+ package inits) over call edges.
@main def exec(inputPath: String, outFile: String) = {
  importCode.ghidra(inputPath)
  val all = cpg.method.l
  val roots = all.filter { m => val n = m.fullName; n.endsWith("main.main") || n.matches(""".*[a-z0-9_/].init(.d+)?$""") }
  val reached = roots.iterator.repeat(_.callee)(_.emit.dedup).fullName.toSet ++ roots.map(_.fullName)
  val calls = cpg.call.filterNot(_.name.startsWith("<operator>")).l
  val noTarget = calls.filter(_.callee.isEmpty)
  val w = new java.io.PrintWriter(outFile, "UTF-8")
  w.println(s"#methods=${all.size} roots=${roots.size} reached=${reached.size} calls=${calls.size} calls_without_target=${noTarget.size}")
  w.println("#sample_untargeted=" + noTarget.take(8).map(c => c.method.fullName + " :: " + c.code).mkString(" | "))
  w.println("#sample_names=" + all.take(5).map(_.fullName).mkString(" | ") + " | " + roots.take(5).map(_.fullName).mkString(" | "))
  reached.toList.sorted.foreach(w.println)
  w.close()
  println("JOERNREACH done")
}
