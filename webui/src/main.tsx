import { render } from "preact";
import { PrimeReactProvider } from "primereact/api";
import "primereact/resources/themes/lara-light-cyan/theme.css";
import "primeicons/primeicons.css";
import { App } from "./app";

render(
  <PrimeReactProvider>
    <App />
  </PrimeReactProvider>,
  document.getElementById("app")!,
);
