using Xunit.Sdk;
using Xunit.v3;

[assembly:Parallelization(Algorithm = ParallelAlgorithm.Conservative, Mode = ParallelMode.None, MaxThreads = 8)]
