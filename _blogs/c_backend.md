---
layout: blog
title: "Compiler backend"
date: 2026-12-02
tags: [compiler]
description: "Instruction selection, liveness analysis, register coloring"
---

### Preface

Alright this is where the real shit happens, and lowkey this is where I started to get burnt out (especially near the end) so because of that my code quality took a HEAVY hit. Regardless we got it compiling SOME things in the end, but there are definitely a lot of points where it crashes lol.

### Ch 9 - Instruction selection

This chapter was lowkey very straight forward because I just had to turn the IR into actual assembly instructions. The idea is to assume I have unlimited registers by using something called `temporaries` so that the next chapters can then efficiently allocate registers. Since I chose x86, which is a CISC ISA, I had to do a lot of checks to try and consolidate large IR chains into one instruction. 

The way we were supposed to do this was by implementing a `maximal munch` algorithm. It is literally just a recursive walk through all statements and ecpressions and then pushing to a list the actual assembly instructions we generate. Then I just reversed that list.

One example is doing `mov t100, qword [t101 + 8]`, this instruction actually would have a very large chain in the IR like: `MOV(TEMP(t100), MEM(OP(PLUS, TEMP(t101), CONST(8))))`. How it would work was that in the `MOV` part, I would check for specific src cases like that and then turn it into a singular instruction. If it doesnt hit then I would recurse through.

Also I had to make sure that expression munches would return a temporary that they store the expression to in case my current expression relies on that previous expression like this: `STM(OP(PLUS, TEMP(t100), TEMP(t101))); STM(OP(MINUS, TEMP(t100), TEMP(t102)))` -> `add t100, 101; sub t100, t102`. 

While I did have to check for edge cases like that, the main pain in the ass was handling pushes and pops since I did the prologue and epilogue in the IR stage. Looking back this was a HUGE mistake as it made things a real pain in the ass later on and then there was a literal part in chapter 11 for the prologue and epilogues!!! More on that later 

### Ch 10 - Liveness analysis

This chapters whole purpose is to set up the next chapter. Since next chapter is register allocation, the whole point of this is to now take all of these temporiaries we are using, and create an interferance graph where each node is a temporary and each edge means that the temporaries are `live` at the same time (interfere). 

What `liveness` refers to is that this certain temporary will be used/needed in the future from whatever point, and because of that it needs to be assigned to a register. If two temporaries are `live` at the same time, that means that they CANNOT be assigned to the same register.

The way we do this is we first have a flowgraph of all the blocks in the certain procedure. Then what we do is we identify all of the temporaries that are both `defined` and `used` in this certain block. A temporary being defined means that, well, it is defined in the certain block (`mov t100, 10` defines `t100` for example). 

However, the interesting and more important one is `used`. This one means that the temporary's value is being used and the value defined to the temporary did NOT come from this block. For example, if I were to define a temporary first and then use it in an addition for example, the temporary is NOT used. But if I only use it and not define it, then it is considered used. 

```
t100 is NOT used:
mov t100, 10
...
add t101, t100

t100 is used:
... no definition for t100 ...
add t101, t100
```

With this we now have a good start, now what we need to do next is define what temporaries are needed coming IN and what are needed coming OUT for each block in the flowgraph. For that we use the following equation from the book:
```
in[n] = use[n] ∪ (out[n] − def[n])
out[n] = ⋃ in[s]
       s ∈ succ[n]
```

After implementing this, however, is not going to immediately get you the correct IN and OUT values. In fact you have to go through all blocks and store their current IN and OUT values and then calculate them over and over until the IN and OUT values from the previous run match the one from the current run. This is because OUT depends on its successor's IN values and IN depends on its current OUT value, so it is going to continually evolve after every run.

P.S: some tips I got from a [youtube video](https://www.youtube.com/watch?v=eeXk_ec1n6g&t=6s) are to make blocks each instruction instead of instruction blocks and to do the walk from bottom up for improved efficiency and accuracy. You want to have the least amount of interferances possible in order to minimize spilling in the future. 

Once you calculate all of these values, creating the interferance graph is pretty straight forward as you just have to follow specific rules from the book to determine which nodes are interfering, and BOOM.
```
Dynamic liveness: A variable a is dynamically live at node n if some execution
of the program goes from n to a use of a without going through any definition
of a.
Static liveness: A variable a is statically live at node n if there is some path
of control-flow edges from n to some use of a that does not go through a
definition of a.
```

### Ch 11 - Register allocation 

I am not gonna lie, there are a lot of concepts in this chapter but I literally just implemented the bare minimum since this semester was exhausting with this project, senior project, and work. I'll go over the base concepts though. 

So now we can do a concept called `register coloring`. This is where I will go through each node and then see which edges it is connected to and then make sure they are all different colors. I have to keep `k` number of colors where `k = number of existing registers`. In my case I did not want to deal with interfering with the calling convention registers so I didnt include them in my list. 

Also if there is no way that you can color all registers without interfering registers having the same color, then you have what is called a `spill`. You then have to go back and modify the instructions to define and store a temporary in memory, and then do the whole process again. I did not implement spilling. 

Now thankfully I did some things wrong in the IR stage where I set up the stack frame and I did the prologue and every time a variable is used it is fetched from memory, so my interfering nodes are a lot more minimal than most. The problem is that it does not allow me to be more efficient with my register  use since I am actually supposed to only reserve stack space for temporaries that spill and then create the prologue in THIS stage (not 4 chapters ago hahahaha). But whatever it let me finish sooner.

Now if you dont have any spilling and you allocate registers you should have correct assembly. I realized function calls would butcher allocated registers and got lazy so i just pushed and popped ALL registers during a fubnction call. If I wasnt lazy I would do it in part of the function prologue and epilogue and ONLY push any register that is used in the specific function. But oh well 

### Ch 12 - Putting it all together

This one all I had to do was make a script that assembles the `.s` file and then links the object file to a compiled runtime library the book gives me. I just had Mr. Claude do it because it was a 4 line script. Here it is running:
```
╭─papichulo@luis-laptop13 ~/Desktop/School/tiger-compiler/src/B_reg_alloc ‹main●› 
╰─$ cat test.tig          
let

  function factorial (a : int) : int = (
    if a = 0 then 1 
    else 
      a * factorial(a-1)
  )
  
in

  print("factorial:");
  print_int(factorial(4));

end

╭─papichulo@luis-laptop13 ~/Desktop/School/tiger-compiler/src/B_reg_alloc ‹main●› 
╰─$ ./tiger test.tig
╭─papichulo@luis-laptop13 ~/Desktop/School/tiger-compiler/src/B_reg_alloc ‹main●› 
╰─$ ./run.sh test.tig.s
factorial:
24
```

And just like that WE ARE DONE!!!!!!!!!!! WOOOOHOOOOOOOOOO. This was a journey of long and exhausting programming work. If I were to do this again I would actually just get already existing parts from chapters 1-8 and then start from the backend to actually learn the real compiler concepts like this and then the optimization chapters. BUT it is nice to see something that I built from scratch work and actually run.

