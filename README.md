# RSA Attack Methods

Python implementation of four classical RSA cryptanalysis attacks.  
Course Work | 3rd Year | Major: Administration, Management and Protection of Computer Networks and Systems

## Attacks Implemented

| Attack | Target Vulnerability | Complexity |
|--------|---------------------|------------|
| Trial Division | Small prime factors | O(√n) |
| Fermat's Attack | Close prime factors (p ≈ q) | O(p-q) |
| Pollard's Rho | Medium-sized factors | O(n^1/4) |
| Wiener Attack | Small private exponent d | O(log n) |

## Key Features

- Vulnerable RSA key generator for each attack type
- Performance measurement and comparison
- Visualization of results (matplotlib)
- Logging system with timestamps
- Miller-Rabin primality test with caching

## Tech Stack

- Python 3.8+
- matplotlib
- numpy

## Usage

```python
analyzer = RSACryptanalysis()
analyzer.run_complete_analysis()
```

## Results

All four attacks achieved 100% success rate against their target vulnerabilities.  
Fermat's attack showed maximum efficiency — execution time in microseconds.

## Key Finding

> RSA security depends on correct parameter generation,  
> not just theoretical algorithm strength.

## Author

Victoria Burlakova  
Information Security Engineer (in progress)  
